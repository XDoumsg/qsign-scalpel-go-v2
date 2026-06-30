// 基础线程任务抽象类，实现了RunnableTask接口，用于管理线程上下文和函数调用堆栈
package com.github.unidbg.thread;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.FunctionCall;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.pointer.UnidbgPointer;
import org.apache.commons.codec.binary.Hex;
import org.apache.commons.collections4.Bag;
import org.apache.commons.collections4.bag.HashBag;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.util.Stack;

public abstract class BaseTask implements RunnableTask {

    // 分配线程堆栈空间（每个线程8页）
    public static final int THREAD_STACK_PAGE = 8;
    private static final Log log = LogFactory.getLog(BaseTask.class);
    // 函数调用堆栈管理（用于追踪嵌套调用）
    private final Stack<FunctionCall> stack = new Stack<>();
    private final Bag<Long> bag = new HashBag<>(); // 记录返回地址出现次数（处理递归等情况）
    private Waiter waiter; // 线程等待器，用于控制任务调度
    private int stackSpaceAllocIndex = -1; // 线程堆栈分配索引，标识线程使用的堆栈区域
    private long context; // 保存的CPU上下文指针（由后端管理）
    private DestroyListener destroyListener;

    // 设置等待器，当启用调试日志时附加调试器
    @Override
    public void setWaiter(Emulator<?> emulator, Waiter waiter) {
        this.waiter = waiter;

        if (waiter != null && log.isTraceEnabled()) {
            emulator.attach().debug(); // 调试模式下附加调试器
        }
    }

    @Override
    public Waiter getWaiter() {
        return waiter;
    }

    // 判断当前任务是否可被调度执行
    @Override
    public final boolean canDispatch() {
        return waiter == null || waiter.canDispatch();
    }

    @Override
    public final boolean isContextSaved() {
        return this.context != 0;
    }

    // 保存当前模拟器的CPU上下文
    @Override
    public final void saveContext(Emulator<?> emulator) {
        Backend backend = emulator.getBackend();
        if (this.context == 0) {
            this.context = backend.context_alloc(); // 分配新的上下文存储空间
        }
        backend.context_save(this.context); // 保存寄存器状态到上下文
    }

    // 弹出上下文并调整PC指针（处理函数返回后的跳转）
    @Override
    public void popContext(Emulator<?> emulator) {
        Backend backend = emulator.getBackend();
        int off = emulator.popContext(); // 获取上下文偏移量
        long pc;
        // 根据架构读取PC寄存器并调整
        if (emulator.is32Bit()) {
            pc = backend.reg_read(ArmConst.UC_ARM_REG_PC).intValue() & 0xfffffffeL;
        } else {
            pc = backend.reg_read(Arm64Const.UC_ARM64_REG_PC).longValue();
        }
        backend.reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_PC : Arm64Const.UC_ARM64_REG_PC, pc + off);
        saveContext(emulator); // 保存调整后的上下文
    }

    // 恢复之前保存的CPU上下文
    @Override
    public void restoreContext(Emulator<?> emulator) {
        emulator.getBackend().context_restore(this.context);
    }

    // 继续执行任务直到指定地址
    protected final Number continueRun(AbstractEmulator<?> emulator, long until) {
        Backend backend = emulator.getBackend();
        backend.context_restore(this.context); // 恢复上下文
        // 获取当前PC值并处理Thumb模式
        long pc;
        if (emulator.is32Bit()) {
            pc = backend.reg_read(ArmConst.UC_ARM_REG_PC).intValue() & 0xfffffffeL;
            if (ARM.isThumb(backend)) {
                pc |= 1; // Thumb模式下PC最低位置1
            }
        } else {
            pc = backend.reg_read(Arm64Const.UC_ARM64_REG_PC).longValue();
            long sp = backend.reg_read(Arm64Const.UC_ARM64_REG_SP).longValue();
            UnidbgPointer spPointer = UnidbgPointer.pointer(emulator, sp);
            if (spPointer != null) {

                UnidbgPointer pointer = UnidbgPointer.pointer(emulator, sp);
                if (pointer != null) {
                    long x29After = pointer.getLong(0);
                    long x30After = pointer.getLong(8);
                    if (x29After == 0 && x30After == 0) {
                        return null;
                    }
                }
            }
        }
        if (log.isDebugEnabled()) {
            log.debug("Continue run task: " + this + " at PC=" + UnidbgPointer.pointer(emulator, pc) + " until 0x" + Long.toHexString(until));
        }

        // 处理等待器的继续执行回调
        Waiter waiter = getWaiter();
        if (waiter != null) {
            waiter.onContinueRun(emulator);
            setWaiter(emulator, null); // 清空等待器
        }
        return emulator.emulate(pc, until); // 启动模拟执行
    }

    // 释放任务占用的资源
    @Override
    public void destroy(Emulator<?> emulator) {
        Backend backend = emulator.getBackend();

        // 释放线程堆栈空间
        if (stackSpaceAllocIndex != -1) {
            emulator.getMemory().freeThreadIndex(stackSpaceAllocIndex);
        }

        // 释放上下文资源
        if (this.context != 0) {
            backend.context_free(this.context);
            this.context = 0;
        }

        // 触发销毁监听器
        if (destroyListener != null) {
            destroyListener.onDestroy(emulator);
        }
    }

    protected final UnidbgPointer allocateStack(Emulator<?> emulator) {
        // 确保堆栈基于STACK_BASE分配（满足某些虚拟化环境的要求）
        if (stackSpaceAllocIndex == -1) {
            stackSpaceAllocIndex = emulator.getMemory().allocateThreadIndex();
        }
        return emulator.getMemory().allocateThreadStack(stackSpaceAllocIndex);
    }

    @Override
    public void setResult(Emulator<?> emulator, Number ret) {
        // 默认空实现，子类可重写以处理执行结果
    }

    @Override
    public void setDestroyListener(DestroyListener listener) {
        this.destroyListener = listener;
    }

    // 压入函数调用信息
    @Override
    public void pushFunction(Emulator<?> emulator, FunctionCall call) {
        stack.push(call);
        bag.add(call.returnAddress, 1); // 记录返回地址

        if (log.isDebugEnabled()) {
            log.debug("Pushed function: " + call.toReadableString(emulator) + ", count=" + bag.getCount(call.returnAddress));
        }
    }

    // 弹出匹配地址的函数调用
    @Override
    public FunctionCall popFunction(Emulator<?> emulator, long address) {
        if (!bag.contains(address)) return null;

        FunctionCall call;
        // 64位架构需校验LR寄存器是否匹配
        if (emulator.is64Bit()) {
            call = stack.peek();
            long lr = emulator.getContext().getLR();
            if (lr != call.returnAddress) return null;

            bag.remove(address, 1);
            stack.pop();
        } else {
            bag.remove(address, 1);
            call = stack.pop();
        }

        if (log.isDebugEnabled()) {
            log.debug("Popped function: " + call.toReadableString(emulator)
                    + " at " + UnidbgPointer.pointer(emulator, address)
                    + ", remaining stack: " + stack.size());
        }
        // 一致性检查（返回地址应匹配）
        if (call.returnAddress != address) {
            for (FunctionCall fc : stack) {
                log.warn("Mismatched return address in stack: " + fc.toReadableString(emulator));
            }
        }
        return call;
    }

    // 返回任务状态字符串（由子类实现具体信息）
    @Override
    public final String toString() {
        return getStatus() + "|" + toThreadString();
    }

    protected abstract String getStatus();  // 获取任务状态描述

    protected abstract String toThreadString(); // 获取线程标识信息

}