package com.k.roottimer;

import com.k.roottimer.IOutputCallback;
import android.os.ParcelFileDescriptor;

interface IShellService {
    int exec(String command, IOutputCallback cb);
    void spawn(String command);
    String readFile(String path);

    /**
     * Small files (<= 256KB): one Binder transaction is enough.
     * Large files must NOT use this: the Binder transaction limit is ~1MB,
     * and base64 of the 6.95MB ksud expands to 9.27MB -> TransactionTooLargeException.
     */
    boolean writeFile(String path, String base64, int mode);

    /**
     * Open the target file for streaming writes and return an fd.
     * The client writes directly with no Binder size limit and no base64
     * or chunking (6.95MB is just one IO). This is how adb push works;
     * Shizuku already gives shell privileges, no need to work around it.
     *
     * @param append false truncates and rewrites
     */
    ParcelFileDescriptor openForWrite(String path, boolean append);

    /** Set POSIX file mode. */
    boolean chmod(String path, int mode);

void destroy();
}
