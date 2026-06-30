package com.github.unidbg.arm;

import com.github.unidbg.Emulator;
import com.github.unidbg.Svc;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneEncoded;
import keystone.KeystoneMode;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import unicorn.Arm64Const;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/**
 * ARM64 系统调用钩子基类
 * 功能：拦截指定系统调用（SVC指令），执行自定义逻辑并控制后续流程
 */
public abstract class Arm64Hook extends Arm64Svc {

    private static final Log log = LogFactory.getLog(Arm64Hook.class);

    // 是否启用后回调机制（Post-Callback）
    private final boolean enablePostCall;

    // 默认构造函数，不启用后回调
    protected Arm64Hook() {
        this(false);
    }

    // 带后回调标志的构造函数
    protected Arm64Hook(boolean enablePostCall) {
        super("Arm64HookSvc"); // 设置默认服务名称
        this.enablePostCall = enablePostCall;
    }

    // 允许自定义名称的构造函数
    @SuppressWarnings("unused")
    public Arm64Hook(String name, boolean enablePostCall) {
        super(name);
        this.enablePostCall = enablePostCall;
    }

    /**
     * 注册钩子时调用，生成并注入机器码
     * @param svcMemory 系统调用内存管理对象
     * @param svcNumber 要拦截的系统调用号
     * @return 包含注入代码的内存指针
     */
    @Override
    public final UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
        byte[] code;
        if (enablePostCall) {
            // 使用Keystone汇编器生成支持后回调的机器码
            try (Keystone keystone = new Keystone(KeystoneArchitecture.Arm64, KeystoneMode.LittleEndian)) {
                KeystoneEncoded encoded = keystone.assemble(Arrays.asList(
                        "svc #0x" + Integer.toHexString(svcNumber),  // 触发原始系统调用

                        // 后回调处理逻辑
                        "ldr x13, [sp]",       // 从栈顶加载返回地址到X13
                        "add sp, sp, #0x8",    // 调整栈指针（栈向上增长）
                        "cmp x13, #0",         // 检查是否有后回调函数
                        "b.eq #0x30",          // 如果X13=0（无回调），跳转到ret指令
                        "blr x13",             // 执行后回调函数

                        // 准备后回调系统调用参数
                        "mov x8, #0",          // 参数1
                        "mov x12, #0x" + Integer.toHexString(svcNumber),   // 保存原始系统调用号
                        "mov x16, #0x" + Integer.toHexString(Svc.POST_CALLBACK_SYSCALL_NUMBER), // 后回调专用系统调用号
                        "svc #0",             // 触发后回调系统调用

                        "ret"                // 返回
                ));
                code = encoded.getMachineCode();
            }
        } else {
            // 直接构造无后回调的机器码（更高效）
            ByteBuffer buffer = ByteBuffer.allocate(12); // 分配12字节空间（3条指令）
            buffer.order(ByteOrder.LITTLE_ENDIAN);
            buffer.putInt(Arm64Svc.assembleSvc(svcNumber)); // svc #svcNumber
            buffer.putInt(0xf84087f1); // ldr x17, [sp], #0x8（加载返回地址并调整栈指针）
            buffer.putInt(0xd61f0220); // br x17（跳转到返回地址）
            code = buffer.array();
        }

        // 将机器码写入模拟器内存
        String name = getName();
        UnidbgPointer pointer = svcMemory.allocate(code.length, "Arm64Hook@"+name);
        pointer.write(0, code, 0, code.length);

        if (log.isDebugEnabled()) {
            log.debug("ARM64 hook installed at: " + pointer);
        }
        return pointer;
    }

    /**
     * 后回调处理（由POST_CALLBACK_SYSCALL_NUMBER触发）
     */
    @Override
    public void handlePostCallback(Emulator<?> emulator) {
        super.handlePostCallback(emulator);

        if (regContext == null) {
            throw new IllegalStateException("Register context not initialized");
        } else {
            regContext.restore(); // 恢复寄存器上下文
        }
    }

    // 寄存器上下文保存对象
    private RegContext regContext;

    /**
     * 系统调用处理入口
     * @return 系统调用的返回值
     */
    @Override
    public final long handle(Emulator<?> emulator) {
        Backend backend = emulator.getBackend();

        // 如果需要后回调，备份寄存器上下文（X29=帧指针，X30=链接寄存器）
        if (enablePostCall) {
            regContext = RegContext.backupContext(emulator,
                    Arm64Const.UC_ARM64_REG_X29,
                    Arm64Const.UC_ARM64_REG_X30);
        }

        // 获取当前栈指针并进行处理
        UnidbgPointer sp = UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_SP);
        try {
            // 执行用户定义的钩子逻辑
            HookStatus status = doHook(emulator);

            // 调整栈指针位置（分配8字节空间）
            sp = sp.share(-8, 0);

            // 根据钩子状态设置返回地址
            if (status.forward || !enablePostCall) {
                sp.setLong(0, status.jump); // 设置跳转地址
            } else {
                sp.setLong(0, 0); // 清除跳转地址
            }

            return status.returnValue;
        } finally {
            // 确保写回栈指针寄存器
            backend.reg_write(Arm64Const.UC_ARM64_REG_SP, sp.peer);
        }
    }

    // 执行钩子逻辑并处理异常
    private HookStatus doHook(Emulator<?> emulator) {
        try {
            return hook(emulator);
        } catch (NestedRun run) {
            // 处理嵌套执行异常（例如需要跳转到其他地址）
            return HookStatus.RET(emulator, run.pc);
        }
    }

    /**
     * 抽象方法 - 需要子类实现的具体钩子逻辑
     * @param emulator 模拟器实例
     * @return HookStatus 钩子执行状态
     * @throws NestedRun 可能抛出嵌套执行异常
     */
    protected abstract HookStatus hook(Emulator<?> emulator) throws NestedRun;
}