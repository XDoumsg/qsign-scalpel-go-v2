package com.github.unidbg.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.FunctionCall;

/**
 * 可运行任务接口，定义任务调度、上下文管理及生命周期控制
 * 实现该接口的类需具备模拟线程/协程的执行控制能力
 */
public interface RunnableTask {

    /**
     * 判断任务是否可被调度执行
     * @return true表示任务处于可运行状态，false表示被阻塞或已完成
     */
    boolean canDispatch();

    /**
     * 保存任务当前执行上下文（寄存器状态、堆栈指针等）
     * @param emulator 模拟器实例
     */
    void saveContext(Emulator<?> emulator);

    /**
     * 检查上下文是否已保存
     * @return true表示存在已保存的上下文快照
     */
    boolean isContextSaved();

    /**
     * 恢复任务之前保存的上下文
     * @param emulator 模拟器实例
     */
    void restoreContext(Emulator<?> emulator);

    /**
     * 销毁任务并释放相关资源
     * @param emulator 模拟器实例
     */
    void destroy(Emulator<?> emulator);

    /**
     * 设置任务等待器（用于实现同步机制）
     * @param emulator 模拟器实例
     * @param waiter 等待条件处理器
     */
    void setWaiter(Emulator<?> emulator, Waiter waiter);

    /**
     * 获取当前关联的等待器
     * @return 可能为null表示无等待条件
     */
    Waiter getWaiter();

    /**
     * 设置任务执行结果
     * @param emulator 模拟器实例
     * @param ret 执行结果数值
     */
    void setResult(Emulator<?> emulator, Number ret);

    /**
     * 设置任务销毁监听器
     * @param listener 销毁事件回调接口
     */
    void setDestroyListener(DestroyListener listener);

    /**
     * 弹出当前上下文（用于异常处理或强制跳转）
     * @param emulator 模拟器实例
     */
    void popContext(Emulator<?> emulator);

    /**
     * 压入函数调用上下文（维护调用栈）
     * @param emulator 模拟器实例
     * @param call 函数调用描述对象
     */
    void pushFunction(Emulator<?> emulator, FunctionCall call);

    /**
     * 弹出函数调用上下文（处理函数返回）
     * @param emulator 模拟器实例
     * @param address 预期返回地址
     * @return 弹出的函数调用对象，null表示栈为空
     */
    FunctionCall popFunction(Emulator<?> emulator, long address);
}