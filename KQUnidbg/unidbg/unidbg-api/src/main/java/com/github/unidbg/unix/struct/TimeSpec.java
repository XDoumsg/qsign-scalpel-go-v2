package com.github.unidbg.unix.struct;

import com.github.unidbg.Emulator;
import com.github.unidbg.pointer.UnidbgStructure;
import com.sun.jna.Pointer;

public abstract class TimeSpec extends UnidbgStructure {

    public static TimeSpec createTimeSpec(Emulator<?> emulator, Pointer ptr) {
        if (ptr == null) {
            return null;
        }
        TimeSpec timeSpec = emulator.is32Bit() ? new TimeSpec32(ptr) : new TimeSpec64(ptr);
        timeSpec.unpack();
        return timeSpec;
    }

    public TimeSpec(Pointer p) {
        super(p);
    }

    public abstract long getTvSec();
    public abstract long getTvNsec();

    public long toMillis() {
        return toNano() / 1000000L;
    }

    public long toNano() {
        return getTvSec() * 1000000000L + getTvNsec();
    }

    public void setNano(long nanos) {
        if (nanos < 0) {
            nanos = 0;
        }
        long tvSec = nanos / 1000000000L; // Convert nanoseconds to seconds
        long tvNsec = nanos % 1000000000L; // Remainder in nanoseconds

        setTv(tvSec, tvNsec);
    }

    protected abstract void setTv(long tvSec, long tvNsec);

}
