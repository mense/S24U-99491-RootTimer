package com.k.roottimer.shizuku

import android.content.ComponentName
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.IBinder
import com.k.roottimer.IOutputCallback
import com.k.roottimer.IShellService
import rikka.shizuku.Shizuku

/**
 * Shizuku 外壳执行器（UserService 方式）。
 *
 * ★ 背景：Shizuku 13.x 已移除 Shizuku#newProcess，官方要求改用 UserService。
 *   Shizuku 用 shell(2000) / u:r:shell:s0 身份通过 app_process 启动我们的
 *   [ShellService] 所在进程，并把 binder 交给 App。
 *
 * ★ 绑定必须异步：
 *   bindUserService 的回调在 binder 线程回来。如果在同一个线程里 await，
 *   回调排不进队列 → 永远等不到 → 表现就是"Shizuku 已连接但 bound=false"。
 *   所以这里只发起绑定、立刻返回；调用方轮询 [isBound]。
 */
object Shell {
    /** 写文件走 fd 流式传输，不再分块，也不受 Binder 1MB 事务上限约束。 */
    const val PERMISSION_REQUEST_CODE = 1001

    @Volatile private var service: IShellService? = null
    @Volatile private var binding = false
    @Volatile var lastError: String? = null
        private set

    /** 诊断计数：发起绑定次数 / 收到回调次数。 */
    @Volatile var bindAttempts = 0
        private set
    @Volatile var bindCallbacks = 0
        private set

    private val args = Shizuku.UserServiceArgs(
        /* ★ 必须用本包真实的 applicationId（主版本 com.k.roottimer），
         * 写错会让 Shizuku 按 uid 校验时判定「package is not owned by <uid>」而拒绝 bind。 */
        ComponentName("com.k.roottimer", ShellService::class.java.name)
    )
        .daemon(false)
        .processNameSuffix("shizuku")
        .debuggable(false)
        /*
         * ★ 改 AIDL 或 ShellService 的实现后，这个数字必须 +1。
         *
         *   Shizuku 靠它判断"要不要重启 UserService 进程"。不递增的话，
         *   升级 APK 后仍在跑的是**旧进程 + 旧 dex**，新方法在它那里不存在，
         *   调用直接回 UNKNOWN_TRANSACTION（binder 码对不上），
         *   表现就是"Shizuku 已连接、UserService 进程也在，但永远读不到数据"。
         *
         *   历史：
         *     6 → 加 writeFileChunk（后来废弃）
         *     7 → 改 fd 传输：openForWrite / chmod
         */
        .version(7)

    private val conn = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            bindCallbacks++
            binding = false
            android.util.Log.i("RootTimer", "onServiceConnected binder=${binder != null}")
            if (binder == null) {
                lastError = "onServiceConnected but binder==null"
                return
            }
            service = IShellService.Stub.asInterface(binder)
            lastError = null
            // 连上了就把失败计数清空，否则下次真断线会被旧的计数卡住
            bindAttempts = 0
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            android.util.Log.w("RootTimer", "onServiceDisconnected")
            service = null
            binding = false
        }

        override fun onNullBinding(name: ComponentName?) {
            // Shizuku 接受了绑定请求但 UserService 进程起不来时会走这里。
            // 不设 binding=false 的话，后续 ensure() 会因 binding==true 而
            // 不再重试，永久锁死在"已连接但读不到数据"。
            binding = false
            lastError = "onNullBinding: UserService 进程未启动（可能 Shizuku 异常，重启 Shizuku 后重试）"
        }
    }

    fun ready(): Boolean = try {
        if (!Shizuku.pingBinder()) false
        else if (Shizuku.isPreV11()) false
        else Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
    } catch (t: Throwable) {
        false
    }

    fun needsPermission(): Boolean = try {
        Shizuku.pingBinder() && !Shizuku.isPreV11() &&
            Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED
    } catch (t: Throwable) {
        false
    }

    fun requestPermission() {
        try {
            if (!Shizuku.isPreV11()) Shizuku.requestPermission(PERMISSION_REQUEST_CODE)
        } catch (_: Throwable) {
        }
    }

    /**
     * 发起绑定（非阻塞，幂等）。
     *
     * ATTEMPT_LIMIT：Shizuku 侧启动 UserService 失败时不会有任何回调，
     * 无限重试只会堆进程（实测堆到 8 个）。所以限次，超限就报错给 UI。
     */
    private const val ATTEMPT_LIMIT = 4

    /** 上次发起绑定的时间，用于"冷却后允许重试"。 */
    @Volatile private var lastBindAt = 0L
    private const val RETRY_COOLDOWN_MS = 8_000L

    fun ensureBinding() {
        if (service != null || binding) return
        if (bindAttempts >= ATTEMPT_LIMIT) {
            // 超过次数后不要永久锁死：冷却一段时间就允许再来。
            // 否则用户重启 Shizuku 后 App 也永远接不上了。
            if (System.currentTimeMillis() - lastBindAt < RETRY_COOLDOWN_MS) {
                if (lastError == null) lastError = "绑定失败 ${bindAttempts} 次"
                android.util.Log.w(
                    "RootTimer",
                    "ensureBinding: 冷却中 attempts=$bindAttempts err=$lastError"
                )
                return
            }
            bindAttempts = 0
            lastError = null
        }
        if (!ready()) {
            android.util.Log.w("RootTimer", "ensureBinding: ready()==false，跳过")
            return
        }
        binding = true
        bindAttempts++
        lastBindAt = System.currentTimeMillis()
        android.util.Log.i("RootTimer", "ensureBinding: 发起绑定 #$bindAttempts")
        try {
            Shizuku.bindUserService(args, conn)
        } catch (t: Throwable) {
            binding = false
            lastError = "bind: ${t.javaClass.simpleName} ${t.message}"
        }
    }

    fun isBound(): Boolean = service != null

    /** 阻塞取服务（只在后台线程用）。 */
    private fun ensure(): IShellService? {
        service?.let { return it }
        ensureBinding()
        val deadline = System.currentTimeMillis() + 6_000
        while (System.currentTimeMillis() < deadline) {
            service?.let { return it }
            Thread.sleep(80)
        }
        if (lastError == null) lastError = "UserService 绑定超时"
        return service
    }

    /** 执行命令并逐行回调。失败返回 -1。 */
    fun run(
        command: String,
        onLine: (String) -> Unit = {}
    ): Int {
        val svc = ensure()
        if (svc == null) {
            if (lastError == null) {
                lastError = when {
                    !Shizuku.pingBinder() -> "Shizuku binder 未运行"
                    needsPermission() -> "Shizuku 未授权"
                    else -> "UserService 未就绪"
                }
            }
            return -1
        }
        return try {
            svc.exec(command, object : IOutputCallback.Stub() {
                override fun onLine(line: String?) {
                    onLine(line ?: "")
                }
            })
        } catch (t: Throwable) {
            /*
             * UNKNOWN_TRANSACTION = binder 码对不上 = 对面跑的是旧 dex。
             *
             * 升级 APK 后如果 UserService 进程没重启，它会继续用旧接口，
             * 新加的 AIDL 方法在它那里不存在。这种情况重试一万次也没用，
             * 必须把版本号（Shell.args.version）提上去逼 Shizuku 重启进程。
             * 这里把话说清楚，不要让用户对着"已连接但读不到"发呆。
             */
            lastError = when {
                t is android.os.RemoteException &&
                    t.message?.contains("UNKNOWN_TRANSACTION") == true ->
                    "UserService 是旧版本（重启手机或清除 Shizuku 数据后重试）"
                else -> "exec: ${t.javaClass.simpleName} ${t.message}"
            }
            -1
        }
    }

    /** 同步执行并返回全部输出。 */
    fun exec(command: String): String {
        val sb = StringBuilder()
        run(command) { sb.appendLine(it) }
        return sb.toString()
    }

    /** 后台启动，脱离会话。返回是否成功发起了进程。 */
    fun spawn(command: String): Boolean {
        return try {
            ensure()?.spawn(command) != null
        } catch (t: Throwable) {
            lastError = "spawn: ${t.javaClass.simpleName} ${t.message}"
            false
        }
    }

    fun readFile(path: String): String = try {
        ensure()?.readFile(path) ?: ""
    } catch (t: Throwable) {
        ""
    }

    /**
     * 写文件到 shell 可写位置。
     *
     * ★ 走 fd，不走 Binder 事务。
     *   Shizuku 给的就是 adb shell 权限，adb push 怎么干我们就怎么干：
     *   服务端 open 出 fd，客户端直接流式 write。
     *   之前把内容 base64 塞 Binder（上限 1MB）是自找麻烦 ——
     *   6.95MB 的 ksud 直接 TransactionTooLargeException。
     */
    fun writeFile(path: String, bytes: ByteArray, mode: Int = 493): Boolean {
        val svc = ensure() ?: return false
        return try {
            val pfd = svc.openForWrite(path, false)
                ?: run {
                    lastWriteError = "openForWrite 返回 null（路径不可写？$path）"
                    return false
                }
            pfd.use { fd ->
                java.io.FileOutputStream(fd.fileDescriptor).use { out ->
                    out.write(bytes)
                    out.flush()
                    // 必须 sync：否则后续 chmod/exec 可能看到不完整内容
                    fd.fileDescriptor.sync()
                }
            }
            if (!svc.chmod(path, mode)) {
                lastWriteError = "chmod 失败（$path）"
                return false
            }
            true
        } catch (t: Throwable) {
            lastWriteError = "${t.javaClass.simpleName}: ${t.message}"
            false
        }
    }

    /** 最近一次 writeFile 失败的原因（UI 展示用）。 */
    @Volatile
    var lastWriteError: String = ""
        private set

    /** 实际文件大小，校验部署是否完整。 */
    fun fileSize(path: String): Long =
        exec("stat -c %s $path 2>/dev/null").trim().toLongOrNull() ?: -1L

    /** 诊断字符串（UI 展示用）。 */
    fun diag(): String = buildString {
        append("ping=").append(runCatching { Shizuku.pingBinder() }.getOrDefault(false))
        append(" perm=").append(runCatching { Shizuku.checkSelfPermission() }.getOrDefault(-1))
        append(" bound=").append(service != null)
        append(" try=").append(bindAttempts)
        append(" cb=").append(bindCallbacks)
        // 真正打一条命令，把退出码暴露出来 —— 光看 bound 判断不了 exec 能不能用
        if (service != null) {
            val probe = StringBuilder()
            val rc = run("echo DIAG_OK") { probe.append(it) }
            append(" rc=").append(rc)
            append(" out=").append(probe.toString().trim().take(20))
        }
        lastError?.let { append(" | ").append(it) }
    }

    fun unbind() {
        service = null
        runCatching { Shizuku.unbindUserService(args, conn, true) }
    }
}
