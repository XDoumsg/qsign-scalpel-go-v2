package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.linux.ARM64SyscallHandler;
import com.github.unidbg.linux.android.dvm.SafeHash;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import java.io.IOException;
import java.io.PipedOutputStream;

public class PipedWriteFileIO extends BaseAndroidFileIO implements AndroidFileIO {

    private static final Log log = LogFactory.getLog(PipedWriteFileIO.class);

    private final int writefd;
    private final PipedOutputStream outputStream;

    public PipedWriteFileIO(PipedOutputStream outputStream, int writefd) {
        super(IOConstants.O_WRONLY);

        this.outputStream = outputStream;
        this.writefd = writefd;
    }

    @Override
    public int write(byte[] data) {
        try {
            if (log.isDebugEnabled()) {
                log.debug(Inspector.inspectString(data, "write fd=" + writefd));
            }
            outputStream.write(data);
            return data.length;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void close() {
        try {
            outputStream.close();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
    @Override
    public FileIO dup2() {
        return new PipedWriteFileIO(outputStream,oflags);
    }
    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        stat.st_mode = 10600;
        stat.st_nlink = 1;
        stat.st_blksize = 4096;
        stat.st_uid = ARM64SyscallHandler.UID;
        stat.st_gid = ARM64SyscallHandler.UID;
        stat.st_dev = 13;
        stat.st_ino = SafeHash.safeHashCodeString2Long(outputStream.toString());
        stat.st_rdev = 0;
        stat.st_size = 0;
        stat.st_blocks = 0;
        stat.setLastModification(System.currentTimeMillis());
        stat.pack();
        return 0;
    }
    @Override
    public String toString() {
        return "PipedWrite: " + writefd;
    }
    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        return -1;
    }
}
