package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.linux.ARM64SyscallHandler;
import com.github.unidbg.linux.android.dvm.SafeHash;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import java.io.IOException;
import java.io.PipedInputStream;
import java.util.Arrays;

public class PipedReadFileIO extends BaseAndroidFileIO implements AndroidFileIO {

    private static final Log log = LogFactory.getLog(PipedReadFileIO.class);

    private final int writefd;
    private final PipedInputStream inputStream;

    public PipedReadFileIO(PipedInputStream inputStream, int writefd) {
        super(IOConstants.O_RDONLY);
        this.inputStream = inputStream;
        this.writefd = writefd;
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        try {
            byte[] receiveBuf = new byte[Math.min(count, inputStream.available())];
            int read = inputStream.read(receiveBuf, 0, receiveBuf.length);
            if (read <= 0) {
                return read;
            }

            byte[] data = Arrays.copyOf(receiveBuf, read);
            buffer.write(0, data, 0, data.length);
            if (log.isDebugEnabled()) {
                log.debug(Inspector.inspectString(data, "read fd=" + writefd));
            }
            return data.length;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public boolean canRead() {
        try {
            return inputStream.available() > 0;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void close() {
        try {
            inputStream.close();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public String toString() {
        return "PipedRead: " + writefd;
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        stat.st_mode = 10600;
        stat.st_nlink = 1;
        stat.st_blksize = 4096;
        stat.st_uid = ARM64SyscallHandler.UID;
        stat.st_gid = ARM64SyscallHandler.UID;
        stat.st_dev = 10;
        stat.st_ino = SafeHash.safeHashCodeString2Long(inputStream.toString());
        stat.st_rdev = 0;
        stat.st_size = 0;
        stat.st_blocks = 0;
        stat.setLastModification(System.currentTimeMillis());
        stat.pack();
        return 0;
    }

    @Override
    public FileIO dup2() {
        return new PipedReadFileIO(inputStream,oflags);
    }

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        return -1;
    }
}
