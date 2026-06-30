package com.github.unidbg.spi;

import com.github.unidbg.Emulator;
import com.github.unidbg.Symbol;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.serialize.Serializable;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import java.io.DataOutput;

public abstract class Dlfcn implements HookListener, Serializable {

    private static final Log log = LogFactory.getLog(Dlfcn.class);

    protected final UnidbgPointer error;

    protected Dlfcn(SvcMemory svcMemory) {
        error = svcMemory.allocate(0x80, "Dlfcn.error");
        assert error != null;
        error.setMemory(0, 0x80, (byte) 0);
    }

    protected final long dlsym(Emulator<?> emulator, long handle, String symbolName) {
        Memory memory = emulator.getMemory();
        Symbol symbol = memory.dlsym(handle, symbolName);
        if (symbol == null) {
            log.info("Find symbol \"" + symbolName + "\" failed: handle=0x" + Long.toHexString(handle) + ", LR=" + emulator.getContext().getLRPointer());
            /**
             * TODO On success, these functions return the address associated with
             *        symbol.  On failure, they return NULL; the cause of the error can
             *        be diagnosed using dlerror(3).
             */
            this.error.setString(0, "Find symbol " + symbolName + " failed");
            return 0;
        }else{
            log.debug("Find symbol \"" + symbolName + "\" success, LR=" + emulator.getContext().getLRPointer());
        }
        return symbol.getAddress();
    }

    @Override
    public void serialize(DataOutput out) {
        throw new UnsupportedOperationException();
    }
}
