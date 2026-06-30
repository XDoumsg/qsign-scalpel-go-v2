package com.github.unidbg.thread;

import com.github.unidbg.Emulator;

public class VForkProcess {
    private final Emulator<?> emulator;
    private final long state;
    private final int pid;
    private final int ppid;
    public VForkProcess(Emulator<?> emulator){
        this.emulator = emulator;
        this.state = emulator.getBackend().context_alloc();
        this.ppid = emulator.getPid();
        this.pid = this.ppid + 10000;
    }
    public int getPid(){
        return pid;

    }
    public int getPPid(){
        return ppid;
    }
    public void restoreContext(){
        emulator.getBackend().context_restore(state);
    }
    public void saveContext(){
        emulator.getBackend().context_save(state);
    }
    public void destroy(){
        emulator.getBackend().context_free(state);
    }
}
