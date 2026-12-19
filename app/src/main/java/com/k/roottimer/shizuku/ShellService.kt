package com.k.roottimer.shizuku

import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.system.Os
import android.util.Base64
import android.util.Log
import com.k.roottimer.IOutputCallback
import com.k.roottimer.IShellService
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader

/**
 * 跑在 Shizuku 提供的 shell 进程里的服务。
 *
 * Shizuku 13.x 移除了 newProcess，唯一受支持的执行方式是 UserService：
 * Shizuku 用 shell(uid 2000) / u:r:shell:s0 身份通过 app_process 启动这个类的
 * 宿主进程，并把 binder 暴露给 App。所以这里 exec 出来的子进程天然带 shell
 * 权限 —— 这正是 exploit 需要的（读 /sys/kernel/tracing）。
 *
 * ★ 输出必须同步收集完再返回：
 *   早先版本用独立线程读 stdin，然后 `t.join(3000)`，结果是
 *   - 输出稍慢就 join 超时，调用方拿到空串（表现为"命令执行了但读不到结果"）；
 *   - 且 fork/exec 与线程一起用，binder 线程池里容易互相卡住。
 *   这里改成直接读流、读完再返回，简单可靠。
 */
class ShellService : IShellService.Stub() {

    companion object {
        /* 单条命令最长执行时间；超过直接 destroyForcibly，避免任一命令（如
         * 无 root 时的 `su -c id`）挂起后把整个 UserService 调用线程永久卡死。 */
        private const val CMD_TIMEOUT_MS = 30_000L
    }

    override fun exec(command: String, cb: IOutputCallback?): Int {
        return try {
            val p = ProcessBuilder("sh", "-c", command)
                .redirectErrorStream(true)
                .apply {
                    environment()["PATH"] =
                        "/sbin:/system/sbin:/system/bin:/system/xbin:/odm/bin:/vendor/bin"
                    environment()["HOME"] = "/data/local/tmp"
                }
                .start()

            // 看门狗：命令超过 CMD_TIMEOUT_MS 未结束就强杀，确保 readLine /
            // waitFor 不会永久阻塞（否则 App 侧 exec 调用永远拿不到返回）。
            val deadline = System.currentTimeMillis() + CMD_TIMEOUT_MS
            val finished = java.util.concurrent.atomic.AtomicBoolean(false)
            val watchdog = Thread {
                try {
                    val left = deadline - System.currentTimeMillis()
                    if (left > 0) Thread.sleep(left)
                    if (!finished.get()) {
                        Log.w("RootTimer", "exec 超时 ${CMD_TIMEOUT_MS}ms 强制结束: $command")
                        p.destroyForcibly()
                    }
                } catch (_: Throwable) {
                }
            }.apply { isDaemon = true; start() }

            // 同步逐行读出，边读边回调；读完再等退出码。
            BufferedReader(InputStreamReader(p.inputStream)).use { r ->
                var line = r.readLine()
                while (line != null) {
                    try {
                        cb?.onLine(line)
                    } catch (_: Throwable) {
                        // App 进程可能已死，忽略
                    }
                    line = r.readLine()
                }
            }
            val rc = p.waitFor()
            finished.set(true)
            watchdog.interrupt()
            rc
        } catch (t: Throwable) {
            try {
                cb?.onLine("ERR: ${t.message}")
            } catch (_: Throwable) {
            }
            -1
        }
    }

    /**
     * 启动一个脱离当前会话的进程并立刻返回。
     * exploit 必须脱离 —— 否则 UserService 被回收时会把它一起带走，
     * 已抢占的内核页被释放 → 硬重启。
     */
    override fun spawn(command: String) {
        try {
            ProcessBuilder("sh", "-c", "setsid sh -c '$command' < /dev/null > /dev/null 2>&1 &")
                .redirectErrorStream(true)
                .start()
        } catch (_: Throwable) {
        }
    }

    override fun readFile(path: String): String {
        return try {
            File(path).readText()
        } catch (t: Throwable) {
            ""
        }
    }

    override fun writeFile(path: String, base64: String, mode: Int): Boolean {
        return try {
            val bytes = Base64.decode(base64, Base64.NO_WRAP)
            val f = File(path)
            f.parentFile?.mkdirs()
            f.writeBytes(bytes)
            applyMode(f, mode)
            true
        } catch (t: Throwable) {
            false
        }
    }

    /**
     * 打开 fd 给客户端写。
     *
     * 这是 adb push 的做法 —— Shizuku 本身就是 shell 权限，
     * 没必要把文件内容塞进 Binder 事务里（还有 1MB 上限）。
     * 客户端拿到 fd 直接流式 write，多大都行。
     */
    override fun openForWrite(path: String, append: Boolean): ParcelFileDescriptor? {
        return try {
            val f = File(path)
            f.parentFile?.mkdirs()
            val mode = ParcelFileDescriptor.MODE_CREATE or
                ParcelFileDescriptor.MODE_WRITE_ONLY or
                (if (append) ParcelFileDescriptor.MODE_APPEND
                 else ParcelFileDescriptor.MODE_TRUNCATE)
            ParcelFileDescriptor.open(f, mode)
        } catch (t: Throwable) {
            null
        }
    }

    override fun chmod(path: String, mode: Int): Boolean {
        return try {
            applyMode(File(path), mode)
            true
        } catch (t: Throwable) {
            false
        }
    }

    /**
     * 按 POSIX mode 位设置权限。
     *
     * ★ 原来用 File.setReadable/Writable/Executable 逐位拼，ownerOnly 参数
     *   的含义是「只作用于 owner」，代码却把它当成「作用于 group/other」，
     *   结果 0755 会被写成 0777（group/other 的写权限也被打开）。
     *   deploy 后面那条 shell chmod 755 只是把结果盖回去了，中间态仍然过宽。
     *   直接用 Os.chmod 一次到位，mode 就是调用方传的 0x1ED。
     */
    private fun applyMode(f: File, mode: Int) {
        Os.chmod(f.absolutePath, mode)
    }

    override fun destroy() {
        System.exit(0)
    }

    override fun asBinder(): IBinder = super.asBinder()
}
