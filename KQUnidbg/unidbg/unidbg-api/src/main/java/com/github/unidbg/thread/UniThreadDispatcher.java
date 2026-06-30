package com.github.unidbg.thread;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.signal.SigSet;
import com.github.unidbg.signal.SignalOps;
import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.signal.UnixSigSet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * 实现抢占式调度的线程调度器，管理多个任务和信号处理
 */
public class UniThreadDispatcher implements ThreadDispatcher {

    private static final Logger log = LoggerFactory.getLogger(UniThreadDispatcher.class);

    private final List<Task> taskList = new ArrayList<>(); // 存储当前待调度的任务队列
    private final AbstractEmulator<?> emulator; // 关联的模拟器实例

    public UniThreadDispatcher(AbstractEmulator<?> emulator) {
        this.emulator = emulator;
    }

    private final List<ThreadTask> threadTaskList = new ArrayList<>(); // 存储待加入调度队列的线程任务

    @Override
    public void addThread(ThreadTask task) {
        threadTaskList.add(task); // 将新线程任务添加到待加入队列
    }

    @Override
    public List<Task> getTaskList() {
        return taskList; // 获取当前任务队列
    }

    @Override
    public boolean sendSignal(int tid, int sig, SignalTask signalTask) {
        // 合并当前任务和线程任务列表以处理信号
        List<Task> list = new ArrayList<>();
        list.addAll(taskList);
        list.addAll(threadTaskList);
        boolean ret = false;
        for (Task task : list) {
            SignalOps signalOps = null;
            // 根据tid确定信号操作的目标：0表示主线程，否则匹配任务ID
            if (tid == 0 && task.isMainThread()) {
                signalOps = this; // 主线程使用调度器自身的信号设置
            }
            if (tid == task.getId()) {
                signalOps = task; // 其他任务使用自己的信号设置
            }
            if (signalOps == null) {
                continue; // 跳过不匹配的任务
            }
            SigSet sigSet = signalOps.getSigMaskSet(); // 获取信号掩码集
            SigSet sigPendingSet = signalOps.getSigPendingSet(); // 获取待处理信号集
            if (sigPendingSet == null) {
                sigPendingSet = new UnixSigSet(0);
                signalOps.setSigPendingSet(sigPendingSet); // 初始化待处理信号集
            }
            // 检查信号是否被屏蔽，若被屏蔽则加入待处理集
            if (sigSet != null && sigSet.containsSigNumber(sig)) {
                sigPendingSet.addSigNumber(sig);
                return false; // 信号被阻塞，未实际发送
            }
            // 处理信号任务
            if (signalTask != null) {
                task.addSignalTask(signalTask); // 添加信号处理任务
                if (log.isTraceEnabled()) {
                    emulator.attach().debug(); // 调试模式下附加调试器
                }
            } else {
                sigPendingSet.addSigNumber(sig); // 无处理任务则标记为待处理
            }
            ret = true; // 信号成功发送
            break;
        }
        return ret;
    }

    private RunnableTask runningTask; // 当前正在运行的任务

    @Override
    public RunnableTask getRunningTask() {
        return runningTask; // 获取当前运行中的任务
    }

    @Override
    public Number runMainForResult(MainTask main) {
        taskList.add(0, main); // 将主任务插入队列头部优先执行

        log.debug("Running main task: {}", main);

        Number ret = run(0, null); // 执行调度循环
        // 清理已完成的任务
        for (Iterator<Task> iterator = taskList.iterator(); iterator.hasNext(); ) {
            Task task = iterator.next();
            if (task.isFinish()) {
                log.debug("Task finished: {}", task);
                task.destroy(emulator); // 释放任务资源
                iterator.remove();
                // 清理关联的信号任务
                for (SignalTask signalTask : task.getSignalTaskList()) {
                    signalTask.destroy(emulator);
                    task.removeSignalTask(signalTask);
                }
            }
        }
        return ret; // 返回主任务执行结果
    }

    @Override
    public void runThreads(long timeout, TimeUnit unit) {
        if (timeout <= 0 || unit == null) {
            throw new IllegalArgumentException("Invalid timeout.");
        }
        run(timeout, unit); // 执行带超时的线程调度
    }

    /**
     * 核心调度方法，处理任务分派和信号处理
     * @param timeout 超时时间，0表示无超时
     * @param unit 时间单位
     * @return 主任务的结果（如果存在）
     */
    private Number run(long timeout, TimeUnit unit) {
        try {
            long start = System.currentTimeMillis();
            while (true) {
                if (taskList.isEmpty()) {
                    throw new IllegalStateException("No tasks to run");
                }
                // 遍历所有任务进行调度
                for (Iterator<Task> iterator = taskList.iterator(); iterator.hasNext(); ) {
                    Task task = iterator.next();
                    if (task.isFinish()) {
                        continue; // 跳过已完成任务
                    }
                    if (task.canDispatch()) { // 检查任务是否可调度
                        log.debug("Dispatching task: {}", task);
                        emulator.set(Task.TASK_KEY, task); // 设置当前任务到模拟器上下文

                        // 处理已保存上下文的信号任务
                        if(task.isContextSaved()) {
                            task.restoreContext(emulator); // 恢复任务上下文
                            // 处理该任务的信号处理任务
                            for (SignalTask signalTask : task.getSignalTaskList()) {
                                if (signalTask.canDispatch()) {
                                    log.debug("Executing signal task: {}", signalTask);
                                    SignalOps ops = task.isMainThread() ? this : task;
                                    try {
                                        this.runningTask = signalTask;
                                        Number ret = signalTask.callHandler(ops, emulator);
                                        log.debug("Signal task completed: {}, result: {}", signalTask, ret);
                                        if (ret != null) {
                                            signalTask.setResult(emulator, ret); // 设置处理结果
                                            signalTask.destroy(emulator); // 清理信号任务
                                            task.removeSignalTask(signalTask);
                                        } else {
                                            signalTask.saveContext(emulator); // 保存当前上下文
                                        }
                                    } catch (PopContextException e) {
                                        this.runningTask.popContext(emulator); // 处理上下文弹出异常
                                    }
                                } else {
                                    log.debug("Skipping signal task: {}", signalTask);
                                }
                            }
                        }

                        try {
                            this.runningTask = task;
                            Number ret = task.dispatch(emulator); // 执行任务分派
                            log.debug("Task dispatched: {}, result: {}", task, ret);
                            if (ret != null) { // 任务完成处理
                                task.setResult(emulator, ret);
                                task.destroy(emulator);
                                iterator.remove();
                                if(task.isMainThread()) { // 主任务完成则返回结果
                                    return ret;
                                }
                            } else {
                                task.saveContext(emulator); // 保存当前上下文以便后续恢复
                            }
                        } catch(PopContextException e) {
                            this.runningTask.popContext(emulator); // 处理上下文弹出异常
                        }
                    } else {
                        // 上下文不可调度时的处理
                        if (log.isTraceEnabled() && task.isContextSaved()) {
                            task.restoreContext(emulator);
                            log.trace("Skipping task due to context: {}", task);
                            emulator.getUnwinder().unwind(); // 调试用堆栈展开
                        } else {
                            log.debug("Skipping task: {}", task);
                        }
                    }
                }

                // 将等待中的线程任务加入调度队列
                Collections.reverse(threadTaskList); // 保持添加顺序
                for (Iterator<ThreadTask> iterator = threadTaskList.iterator(); iterator.hasNext(); ) {
                    taskList.add(0, iterator.next());
                    iterator.remove();
                }

                // 超时检查
                if (timeout > 0 && unit != null &&
                        System.currentTimeMillis() - start >= unit.toMillis(timeout)) {
                    return null;
                }
                if (taskList.isEmpty()) { // 无任务时退出
                    return null;
                }

                // 调试模式下暂停1秒以便观察
                if (log.isDebugEnabled()) {
                    try {
                        TimeUnit.SECONDS.sleep(1);
                    } catch (InterruptedException ignored) {
                    }
                }
            }
        } finally {
            this.runningTask = null; // 清理运行任务状态
            emulator.set(Task.TASK_KEY, null); // 清除模拟器中的任务引用
        }
    }

    @Override
    public int getTaskCount() {
        return taskList.size() + threadTaskList.size(); // 返回总任务数
    }

    // 主线程信号管理字段
    private SigSet mainThreadSigMaskSet;    // 主线程信号掩码
    private SigSet mainThreadSigPendingSet; // 主线程待处理信号

    @Override
    public SigSet getSigMaskSet() {
        return mainThreadSigMaskSet; // 获取主线程信号掩码
    }

    @Override
    public void setSigMaskSet(SigSet sigMaskSet) {
        this.mainThreadSigMaskSet = sigMaskSet; // 设置主线程信号掩码
    }

    @Override
    public SigSet getSigPendingSet() {
        return mainThreadSigPendingSet; // 获取主线程待处理信号
    }

    @Override
    public void setSigPendingSet(SigSet sigPendingSet) {
        this.mainThreadSigPendingSet = sigPendingSet; // 设置主线程待处理信号
    }
}