package com.github.unidbg.virtualmodule.android;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.virtualmodule.VirtualModule;
import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneEncoded;
import keystone.KeystoneMode;
import unicorn.Arm64Const;

import java.util.Arrays;
import java.util.Map;

public class LinuxVDSOModule extends VirtualModule<VM> {
    public static final byte[] keystoneEncoded1 = new Keystone(KeystoneArchitecture.Arm64, KeystoneMode.LittleEndian).assemble(Arrays.asList("movz x8, #0xa9", "svc #0", "ret")).getMachineCode();
    public static final byte[] keystoneEncoded2 = new Keystone(KeystoneArchitecture.Arm64, KeystoneMode.LittleEndian).assemble(Arrays.asList("movz x8, #0x71", "svc #0", "ret")).getMachineCode();
    
    public LinuxVDSOModule(Emulator<?> emulator) {
        super(emulator, null, "linux-vdso.so.1");
    }

    @Override
    protected void onInitialize(Emulator<?> emulator, final VM vm, Map<String, UnidbgPointer> symbols) {
        SvcMemory svcMemory = emulator.getSvcMemory();
        symbols.put("__kernel_gettimeofday", svcMemory.registerSvc(new Arm64Svc() {
            @Override
            public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                UnidbgPointer pointer = svcMemory.allocate(keystoneEncoded1.length, "__kernel_gettimeofday");
                pointer.write(0, keystoneEncoded1, 0, keystoneEncoded1.length);
                return pointer;
            }

            @Override
            public long handle(Emulator<?> emulator) {
                return emulator.getBackend().reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
            }
        }));
        symbols.put("__kernel_clock_gettime", svcMemory.registerSvc(new Arm64Svc() {
            @Override
            public UnidbgPointer onRegister(SvcMemory svcMemory, int svcNumber) {
                UnidbgPointer pointer = svcMemory.allocate(keystoneEncoded2.length, "__kernel_clock_gettime");
                pointer.write(0, keystoneEncoded2, 0, keystoneEncoded2.length);
                return pointer;
            }
            @Override
            public long handle(Emulator<?> emulator) {
                return emulator.getBackend().reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
            }
        }));
    }
}
