package com.github.unidbg.linux.thread;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.ThreadTask;
import com.sun.jna.Pointer;
import unicorn.Arm64Const;
import unicorn.ArmConst;

/**
 * 模拟Android 6.0（Marshmallow）及更高版本的线程实现
 * 处理线程创建、寄存器初始化、TLS设置及线程退出逻辑
 */
public class MarshmallowThread extends ThreadTask {

    private final UnidbgPointer fn;        // 线程入口函数指针
    private final UnidbgPointer thread;    // 线程结构体指针（pthread_t结构）
    private Pointer tidptr;                // 存储线程ID的系统内存地址
    private Pointer errno;                 // 线程本地错误号存储地址

    /**
     * 构造函数
     * @param emulator 模拟器实例
     * @param fn 线程入口函数地址
     * @param thread 线程参数结构体指针
     * @param tidptr 系统用于返回线程ID的内存地址
     * @param tid 分配的线程ID
     */
    public MarshmallowThread(Emulator<?> emulator, UnidbgPointer fn, UnidbgPointer thread, Pointer tidptr, int tid) {
        super(tid, emulator.getReturnAddress());
        this.fn = fn;
        this.thread = thread;
        this.tidptr = tidptr;
    }

    /**
     * 设置线程退出状态并清理资源
     * @param status 退出状态码
     */
    @Override
    public void setExitStatus(int status) {
        super.setExitStatus(status);

        // 当线程退出时，将tidptr置零通知系统
        if (tidptr != null) {
            tidptr.setInt(0, 0);  // 对应pthread_join的清理机制
        }
    }

    /**
     * 设置线程本地errno值
     * @param emulator 模拟器实例
     * @param errno 错误码
     * @return 是否设置成功
     */
    @Override
    public boolean setErrno(Emulator<?> emulator, int errno) {
        if (this.errno != null) {
            this.errno.setInt(0, errno);  // 直接写入线程本地存储的errno区域
            return true;
        }
        return super.setErrno(emulator, errno);  // 回退到全局errno
    }

    /**
     * 生成线程描述信息
     */
    @Override
    public String toThreadString() {
        return String.format("MarshmallowThread tid=%d, fn=%s, arg=%s, tidptr=%s",
                id, fn, thread, tidptr);
    }

    /**
     * 线程启动核心逻辑
     * @param emulator 模拟器实例
     * @return 线程返回值（通常为退出状态码）
     */
    @Override
    protected Number runThread(AbstractEmulator<?> emulator) {
        Backend backend = emulator.getBackend();
        UnidbgPointer stack = allocateStack(emulator);  // 分配线程栈空间

        if (emulator.is32Bit()) {
            // ARMv7架构寄存器设置
            Pointer tls = thread.share(0x48);  // TLS位于线程结构体偏移0x48处
            this.errno = tls.share(8);          // errno位于TLS偏移8字节

            backend.reg_write(ArmConst.UC_ARM_REG_R0, UnidbgPointer.nativeValue(thread));  // 参数传递
            backend.reg_write(ArmConst.UC_ARM_REG_SP, stack.peer);       // 栈指针设置
            backend.reg_write(ArmConst.UC_ARM_REG_C13_C0_3, UnidbgPointer.nativeValue(tls));  // TLS寄存器
            backend.reg_write(ArmConst.UC_ARM_REG_LR, until);             // 返回地址（模拟器停止地址）
        } else {
            // ARMv8架构寄存器设置
            Pointer tls = thread.share(0xb0);  // TLS位于线程结构体偏移0xb0处
            this.errno = tls.share(16);         // errno位于TLS偏移16字节

            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, UnidbgPointer.nativeValue(thread));  // 参数传递
            backend.reg_write(Arm64Const.UC_ARM64_REG_SP, stack.peer);    // 栈指针设置
            backend.reg_write(Arm64Const.UC_ARM64_REG_TPIDR_EL0, UnidbgPointer.nativeValue(tls));  // 线程ID寄存器
            backend.reg_write(Arm64Const.UC_ARM64_REG_LR, until);        // 返回地址
        }

        // 启动模拟执行，从fn地址运行到until地址
        return emulator.emulate(this.fn.peer, until);
    }

    /**
     * 设置线程ID存储地址（对应set_tid_address系统调用）
     * @param tidptr 系统提供的存储地址
     */
    public void set_tid_address(Pointer tidptr) {
        this.tidptr = tidptr;  // 用于内核通知线程退出
    }
}