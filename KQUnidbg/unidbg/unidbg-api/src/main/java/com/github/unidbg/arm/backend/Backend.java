package com.github.unidbg.arm.backend;

import com.github.unidbg.debugger.BreakPoint;
import com.github.unidbg.debugger.BreakPointCallback;

/**
 * 模拟器后端接口，定义底层硬件操作和调试功能
 */
public interface Backend {

    /**
     * 初始化后端实现
     */
    void onInitialize();

    /**
     * 切换CPU到用户模式
     */
    void switchUserMode();

    /**
     * 启用VFP（向量浮点运算单元）
     */
    void enableVFP();

    // 寄存器操作 //

    /**
     * 读取通用寄存器值
     * @param regId 寄存器编号（如ARM中的R0-R15）
     */
    Number reg_read(int regId) throws BackendException;

    /**
     * 读取向量寄存器值（如NEON寄存器）
     * @param regId 向量寄存器编号
     * @return 128位向量数据的字节数组表示
     */
    byte[] reg_read_vector(int regId) throws BackendException;

    /**
     * 写入向量寄存器值
     * @param regId 向量寄存器编号
     * @param vector 128位向量数据的字节数组
     */
    void reg_write_vector(int regId, byte[] vector) throws BackendException;

    /**
     * 写入通用寄存器值
     * @param regId 寄存器编号
     * @param value 要写入的数值
     */
    void reg_write(int regId, Number value) throws BackendException;

    // 内存操作 //

    /**
     * 读取内存数据
     * @param address 内存地址
     * @param size 读取长度
     * @return 读取到的字节数组
     */
    byte[] mem_read(long address, long size) throws BackendException;

    /**
     * 写入内存数据
     * @param address 目标地址
     * @param bytes 要写入的字节数据
     */
    void mem_write(long address, byte[] bytes) throws BackendException;

    /**
     * 内存映射
     * @param address 映射起始地址
     * @param size 映射区域大小
     * @param perms 权限标志（如读/写/执行）
     */
    void mem_map(long address, long size, int perms) throws BackendException;

    /**
     * 修改内存保护属性
     * @param address 起始地址
     * @param size 区域大小
     * @param perms 新权限标志
     */
    void mem_protect(long address, long size, int perms) throws BackendException;

    /**
     * 取消内存映射
     * @param address 起始地址
     * @param size 区域大小
     */
    void mem_unmap(long address, long size) throws BackendException;

    // 调试功能 //

    /**
     * 添加断点
     * @param address 断点地址
     * @param callback 断点触发回调
     * @param thumb 是否为Thumb模式
     * @return BreakPoint对象
     */
    BreakPoint addBreakPoint(long address, BreakPointCallback callback, boolean thumb);

    /**
     * 移除断点
     * @param address 断点地址
     * @return 是否移除成功
     */
    boolean removeBreakPoint(long address);

    /**
     * 设置单步执行模式
     * @param singleStep 单步模式标识
     */
    void setSingleStep(int singleStep);

    /**
     * 启用快速调试模式
     * @param fastDebug 是否启用快速调试
     */
    void setFastDebug(boolean fastDebug);

    // JIT相关 //

    /**
     * 清除JIT代码缓存
     * @param begin 起始地址
     * @param end 结束地址
     */
    void removeJitCodeCache(long begin, long end) throws BackendException;

    // 钩子函数 //

    /**
     * 添加代码执行钩子
     * @param callback 代码钩子回调
     * @param begin 起始地址范围
     * @param end 结束地址范围
     * @param user_data 用户自定义数据
     */
    void hook_add_new(CodeHook callback, long begin, long end, Object user_data) throws BackendException;

    /**
     * 添加调试器钩子
     * @param callback 调试钩子回调
     * @param begin 起始地址范围
     * @param end 结束地址范围
     * @param user_data 用户自定义数据
     */
    void debugger_add(DebugHook callback, long begin, long end, Object user_data) throws BackendException;

    /**
     * 添加内存读操作钩子
     * @param callback 读钩子回调
     * @param begin 起始地址范围
     * @param end 结束地址范围
     * @param user_data 用户自定义数据
     */
    void hook_add_new(ReadHook callback, long begin, long end, Object user_data) throws BackendException;

    /**
     * 添加内存写操作钩子
     * @param callback 写钩子回调
     * @param begin 起始地址范围
     * @param end 结束地址范围
     * @param user_data 用户自定义数据
     */
    void hook_add_new(WriteHook callback, long begin, long end, Object user_data) throws BackendException;

    /**
     * 添加内存事件钩子
     * @param callback 内存事件回调
     * @param type 事件类型
     * @param user_data 用户自定义数据
     */
    void hook_add_new(EventMemHook callback, int type, Object user_data) throws BackendException;

    /**
     * 添加中断处理钩子
     * @param callback 中断回调
     * @param user_data 用户自定义数据
     */
    void hook_add_new(InterruptHook callback, Object user_data) throws BackendException;

    /**
     * 添加代码块执行钩子
     * @param callback 代码块回调
     * @param begin 起始地址范围
     * @param end 结束地址范围
     * @param user_data 用户自定义数据
     */
    void hook_add_new(BlockHook callback, long begin, long end, Object user_data) throws BackendException;

    // 执行控制 //

    /**
     * 启动模拟执行
     * @param begin 起始地址
     * @param until 终止地址
     * @param timeout 超时时间（毫秒）
     * @param count 最大指令数
     */
    void emu_start(long begin, long until, long timeout, long count) throws BackendException;

    /**
     * 停止模拟执行
     */
    void emu_stop() throws BackendException;

    /**
     * 销毁后端资源
     */
    void destroy() throws BackendException;

    // 上下文管理 //

    /**
     * 恢复CPU上下文
     * @param context 上下文指针
     */
    void context_restore(long context);

    /**
     * 保存CPU上下文
     * @param context 上下文指针
     */
    void context_save(long context);

    /**
     * 分配上下文内存
     * @return 上下文指针
     */
    long context_alloc();

    /**
     * 释放上下文内存
     * @param context 要释放的上下文指针
     */
    void context_free(long context);

    /**
     * 获取系统页大小
     * @return 内存页大小（字节）
     */
    int getPageSize();

    /**
     * 注册指令计数钩子
     * @param emu_count 最大指令数阈值
     */
    void registerEmuCountHook(long emu_count);
}