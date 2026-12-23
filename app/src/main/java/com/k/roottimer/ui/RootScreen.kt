package com.k.roottimer.ui

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.k.roottimer.exploit.DeviceInfo
import com.k.roottimer.exploit.DeviceProbe
import com.k.roottimer.exploit.Engine
import com.k.roottimer.exploit.KernelDirty
import com.k.roottimer.exploit.Phase
import com.k.roottimer.exploit.RunState
import com.k.roottimer.exploit.busy
import com.k.roottimer.shizuku.Shell
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

private val Accent = Color(0xFF0A84FF)
private val Ok = Color(0xFF30D158)
private val Warn = Color(0xFFFF9F0A)
private val Err = Color(0xFFFF453A)

/**
 * 主页（原「提权」Lab）。
 *
 * 布局：
 *   上半部分 —— 设备/内核校验、实时系统状态、主按钮
 *   下半部分 —— 实时运行窗口（参考 s24u-dzi1 的窗口样式：
 *               mac 风格三色点 + 标题栏 + 等宽字体逐行日志）
 */
@Composable
fun RootScreen(
    state: RunState,
    isLight: Boolean,
    onStart: () -> Unit,
    onGrant: () -> Unit,
) {
    val ink = if (isLight) Color(0xFF1C1C1E) else Color(0xFFF2F2F7)
    val sub = ink.copy(alpha = 0.55f)
    val card = if (isLight) Color.White.copy(alpha = 0.72f)
    else Color.White.copy(alpha = 0.06f)

    var shizukuReady by remember { mutableStateOf(Shell.ready()) }
    var needGrant by remember { mutableStateOf(Shell.needsPermission()) }
    var rootId by remember { mutableStateOf<String?>(null) }

    /*
     * 内核脏状态：本地文件轮询，不碰 binder、不依赖 Shizuku。
     * 设备重启后 boot_id 变化，KernelDirty.reason 会自动解锁，这里跟着刷新。
     */
    val appContext = LocalContext.current.applicationContext
    var dirtyReason by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) {
        while (true) {
            dirtyReason = withContext(Dispatchers.IO) {
                KernelDirty.reason(appContext)
            }
            delay(3000)
        }
    }

    // Shizuku / root 状态轮询（切 IO，别在主线程碰 binder）
    LaunchedEffect(Unit) {
        var lastSuProbeAt = 0L
        while (true) {
            withContext(Dispatchers.IO) {
                val r = Shell.ready()
                val n = Shell.needsPermission()

                /*
                 * ★ root 检测限频。
                 *
                 *   `su -c id` 在没 root 的机器上会卡到超时（现在 ShellService
                 *   有 30s 看门狗兜底，不会永久挂），且占用 UserService。
                 *   之前每 2.5s 都跑，设备信息读取排在它后面被拖慢。
                 *   现在：30s 才探一次，且拿到结论（rootId 非 null）后不再查。
                 */
                val now = System.currentTimeMillis()
                val willProbe = r && rootId == null && now - lastSuProbeAt > 30_000
                if (willProbe) lastSuProbeAt = now
                val root = if (willProbe) {
                    Shell.exec("su -c 'id' 2>/dev/null").trim()
                        .takeIf { it.contains("uid=0") }
                } else rootId

                withContext(Dispatchers.Main) {
                    shizukuReady = r
                    needGrant = n
                    if (r && root != null) rootId = root
                }
            }
            delay(2500)
        }
    }

    // 系统状态 + 设备信息轮询
    LaunchedEffect(shizukuReady) {
        while (shizukuReady) {
            Shell.ensureBinding()
            /*
             * 还没绑上 UserService 时快速重试（300ms），
             * 绑上之后按 5s 慢轮询。
             *
             * 原来不管绑没绑上都固定等 5s —— 冷启动时 UserService
             * 要几百毫秒才连上，用户就得白白多等一个 5 秒周期，
             * 叠加几次重试就是"卡住十几秒"的观感。
             */
            val bound = Shell.isBound()
            Engine.refreshAll()
            delay(if (bound) 5000 else 300)
        }
    }

    // 本地秒针：只驱动时间流逝的显示，不碰 binder，所以每秒平滑跳
    var tick by remember { mutableLongStateOf(0L) }
    LaunchedEffect(Unit) {
        while (true) {
            tick = System.currentTimeMillis()
            delay(1000 - (System.currentTimeMillis() % 1000))
        }
    }

    val dev = state.device
    val stat = state.stat
    val refuse = DeviceProbe.check(dev)
    val mismatch = DeviceProbe.mismatchReport(dev)

    /*
     * 固件不匹配的处理。
     *
     * 原来 refuse != null 就直接禁用按钮，跨版本一点机会都没有。现在改成：
     * 可降级的不匹配 → 弹窗让用户选；机型不符 → 仍然硬拦（那个是真会变砖，
     * 不能给"继续"）。用户确认后本次会话内不再重复弹窗。
     *
     * ★ 「跨版本能跑通」并不是因为符号运行时解析：payload 的符号地址是编译期
     *   硬编码的链接地址，运行时只反推 KASLR slide。真正可信的依据是离线核验
     *   过符号地址未漂移、并已加入 SUPPORTED_BUILDS 的构建；其余固件只是允许
     *   用户自行承担风险尝试，不承诺成功率。
     */
    var mismatchAccepted by remember { mutableStateOf(false) }
    var showMismatch by remember { mutableStateOf(false) }

    val blockingReason = when {
        // 内核脏优先级最高：此时再跑一轮就是踩 UAF，不给任何"仍然继续"入口
        dirtyReason != null -> "内核已脏，请手动重启设备后再运行"
        refuse == null -> null
        mismatch != null && !mismatch.fatal && mismatchAccepted -> null
        else -> refuse
    }

    // 倒计时用「采样值 + 本地经过时间」补算，避免 5 秒才跳一格
    val statAtMs = remember(stat) { System.currentTimeMillis() }
    val liveUptimeMs = remember(stat, tick) {
        if (stat.valid) stat.uptimeMs + (tick - statAtMs).coerceAtLeast(0)
        else 0L
    }
    val running = state.phase.busy
    val hasRoot = rootId != null || state.phase == Phase.SUCCESS

    // 点过"开始提权"后自动滚到日志窗（只触发一次）
    var openedOnce by remember { mutableStateOf(false) }

    // 撒花：token 每 +1 重放一次 2.6s 动画
    var celebrateToken by remember { mutableStateOf(0) }
    LaunchedEffect(state.phase) {
        if (state.phase == Phase.SUCCESS) celebrateToken++
    }

    /*
     * 布局：标题固定 → 上方内容可滚 → 日志窗占固定比例。
     *
     * ★ 日志窗用「屏幕高度的百分比」定高，不用 weight(1f)。
     *   之前两个兄弟都用 weight，日志窗只能分到可怜的一点高度，
     *   卡片行数一多就更矮。改成明确比例后，窗口高度稳定可控。
     */
    // 底栏是悬浮的：16dp 外边距 + 约 64dp 高度 + 呼吸
    val bottomReserve = 88.dp

    // 整页滚动状态：点"开始提权"后要滚动到日志窗
    val pageScroll = rememberScrollState()

    /*
     * 所有内容平铺，整页可滚。
     * 日志窗平时给"一屏的 42%"，运行中放大到"整屏"，并自动滑到位。
     */
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val screenH = maxHeight

        /*
         * 日志窗高度 = 屏幕高度的 70%。
         *
         * 之前给 260dp 太矮，只看得到几行。现在布局是"整页可滚"，
         * 日志窗高一点不影响卡片和按钮 —— 往下滑就能看到，
         * 不用为了迁就它们把窗口压小。
         */
        val consoleH = (screenH * 0.70f).coerceIn(420.dp, 900.dp)

    /*
     * 点"开始提权"后：一次性滑到页面底部就结束，不再持续跟随。
     *
     * 之前用 snapshotFlow 一直 scrollTo，日志一变多就成"屏幕一直在往下滚"，
     * 用户往上翻会被立刻拽回去，滚动事件不停派发也让底栏 dock 一直藏着。
     * 现在只滚一次 —— 下滑本身就会让 AppScaffold 的 nestedScroll 收起 dock。
     *
     * 仍然要等 maxValue 连续稳定几帧：日志窗和点击后新增的进度行都要
     * 重新测量，太早读到的 maxValue 是旧值，会"滚了但没滚到底"。
     * 用瞬时 scrollTo 而不是动画，避免被重组打断。
     */
    LaunchedEffect(openedOnce) {
        if (!openedOnce) return@LaunchedEffect
        var prev = -1
        var stable = 0
        var frames = 0
        while (stable < 2 && frames < 12) {
            withFrameNanos { }
            val m = pageScroll.maxValue
            stable = if (m == prev && m > 0) stable + 1 else 0
            prev = m
            frames++
        }
        if (pageScroll.maxValue > 0) pageScroll.scrollTo(pageScroll.maxValue)
    }

    /*
     * 布局（从简）：
     *   标题（固定） → 下面整块可滚（卡片 + 按钮 + 日志窗）
     *
     * ★ 就这一层结构，不再嵌套 Box + Column + weight 那套。
     *   之前为了"标题固定"绕了 Box(weight) 包 Column(verticalScroll)，
     *   结果日志窗跑到了 Box 外面、和卡片重叠，改了好几轮都没对。
     *   这里用最直白的写法：外层 Column 不滚，标题是第一个子项，
     *   第二个子项是 weight(1f) + verticalScroll 的内容区。
     */
    Column(Modifier.fillMaxSize()) {

        // ── 标题（固定，不参与滚动）──
        Column(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                .padding(top = 44.dp)
        ) {
            Text(
                "Root Timer",
                color = ink,
                fontSize = 29.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = (-0.5).sp
            )
            Text(
                "S24U 99491 Root · v2.0 · SM-S9280 ${DeviceInfo.SUPPORTED_BUILD_HINT}",
                color = sub,
                fontSize = 13.sp,
                modifier = Modifier.padding(top = 2.dp)
            )
        }

        Spacer(Modifier.height(14.dp))

        // ── 内容区（卡片 + 按钮 + 日志窗，整块滚动）──
        Column(
            Modifier
                .fillMaxWidth()
                .weight(1f)
                .verticalScroll(pageScroll)
                .padding(horizontal = 20.dp)
        ) {
            // 校验卡
            GlassCard(card) {
                if (!dev.present) {
                    Text(
                        "正在读取设备信息…",
                        color = sub, fontSize = 13.sp,
                        modifier = Modifier.padding(vertical = 14.dp)
                    )
                } else {
                    CheckRow("设备", dev.modelShort, dev.modelOk, ink, sub)
                    CheckRow(
                        "内核", dev.kernelShort, dev.kernelOk, ink, sub,
                        hint = if (dev.kernelOk) null else "需要 ${DeviceInfo.SUPPORTED_KERNELS.joinToString(" / ")}"
                    )
                    CheckRow(
                        "构建", dev.buildShort, dev.buildOk, ink, sub,
                        hint = if (dev.buildOk) null else "需要 ${DeviceInfo.SUPPORTED_BUILD_HINT}"
                    )
                }
                CheckRow(
                    "Shizuku",
                    if (shizukuReady) "已连接" else if (needGrant) "待授权" else "未运行",
                    shizukuReady, ink, sub
                )
                CheckRow(
                    "Root", if (hasRoot) "已获取" else "未获取",
                    hasRoot, ink, sub,
                    valueColor = if (hasRoot) Ok else sub
                )
            }

            Spacer(Modifier.height(10.dp))

            // 实时状态卡
            GlassCard(card) {
                if (!stat.valid) {
                    Text(
                        "等待系统状态…",
                        color = sub, fontSize = 13.sp,
                        modifier = Modifier.padding(vertical = 14.dp)
                    )
                } else {
                    // 99491：冷却 / 负载 / 内存 / 运行时长不再作为拦截条件，
                    // 仅展示实时状态；"开机冷却"改为正向的"运行时间"。
                    CheckRow(
                        "运行时间", fmtUptime(liveUptimeMs), true, ink, sub
                    )
                    CheckRow(
                        "系统负载",
                        "${"%.2f".format(stat.load1)} / ${"%.2f".format(stat.load5)}",
                        true, ink, sub
                    )
                    CheckRow(
                        "可用内存",
                        if (stat.availKb < 0) "—"
                        else "${stat.availKb / 1024} MB",
                        true, ink, sub
                    )
                    CheckRow(
                        "残留进程",
                        if (stat.leftOver > 0) "${stat.leftOver} 个" else "无",
                        stat.leftOver == 0, ink, sub
                    )
                }
            }

            Spacer(Modifier.height(14.dp))

            // 主按钮
            val btnText = when {
                running -> state.phase.label
                needGrant -> "授予 Shizuku 权限"
                !shizukuReady -> "Shizuku 未运行"
                !dev.present -> "读取设备信息…"
                dirtyReason != null -> "内核已脏 · 需手动重启"
                blockingReason != null ->
                    if (mismatch?.fatal == true) "机型不支持" else "固件不匹配"
                hasRoot -> "提权成功"
                else -> "开始提权"
            }
            /*
             * 可降级的不匹配：按钮保持可点，点了弹窗确认 —— 让用户看清单据
             * 再决定，而不是直接锁死。机型不符仍禁用。
             */
            val softMismatch = refuse != null && mismatch != null && !mismatch.fatal
            val enabled = !running && (shizukuReady || needGrant) &&
                dirtyReason == null &&
                (blockingReason == null || (softMismatch && !mismatchAccepted))

            PulsingButton(
                text = btnText,
                running = running,
                enabled = enabled,
                accent = if (hasRoot) Ok else Accent,
                onClick = {
                    when {
                        // 已经拿到 root：不需要再跑一遍，点一下只撒花
                        hasRoot -> celebrateToken++
                        needGrant -> onGrant()
                        softMismatch && !mismatchAccepted -> showMismatch = true
                        else -> {
                            openedOnce = true
                            onStart()
                        }
                    }
                }
            )

            // 拒绝原因
            if (dirtyReason != null) {
                Spacer(Modifier.height(8.dp))
                Text(
                    "⚠ 内核已脏（$dirtyReason）\n" +
                        "本工具不会自动重启，也不会重跑；请自行手动重启设备",
                    color = Err, fontSize = 11.5.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth()
                )
            } else if (blockingReason != null) {
                Spacer(Modifier.height(8.dp))
                Text(
                    if (softMismatch) "⚠ ${blockingReason}（点按钮查看详情）"
                    else "⚠ $blockingReason",
                    color = Err, fontSize = 11.5.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth()
                )
            }
            if (softMismatch && mismatchAccepted) {
                Spacer(Modifier.height(6.dp))
                Text(
                    "已按你的确认在跨版本环境运行",
                    color = Warn, fontSize = 11.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth()
                )
            }

            // 进度行
            if (state.phase != Phase.IDLE) {
                Spacer(Modifier.height(10.dp))
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        Modifier.size(7.dp).background(
                            when (state.phase) {
                                Phase.SUCCESS -> Ok
                                Phase.FAILED -> Err
                                else -> Accent
                            }, CircleShape
                        )
                    )
                    Spacer(Modifier.width(7.dp))
                    Text(
                        buildString {
                            append(state.detail.ifEmpty { state.phase.label })
                            if (state.attempt > 0) append(" · 第${state.attempt}次")
                            if (state.startedAt > 0) {
                                val end = if (state.finishedAt > 0) state.finishedAt else tick
                                val sec = ((end - state.startedAt) / 1000).coerceAtLeast(0)
                                append(" · ")
                                append(if (sec < 60) "${sec}s" else "${sec / 60}m${sec % 60}s")
                            }
                        },
                        color = sub, fontSize = 12.sp, textAlign = TextAlign.Center
                    )
                }
            }

            // KSU 状态独立显示：root 成功但 KSU 加载与否另算
            if (state.phase == Phase.SUCCESS && state.ksuLoaded != null) {
                Spacer(Modifier.height(6.dp))
                Text(
                    text = if (state.ksuLoaded == true)
                        "KSU 已加载：su / 管理器可用（重启后失效）"
                    else
                        "KSU 未加载：内核提权已成功，但无 su / 管理器（重启后可重试）",
                    color = if (state.ksuLoaded == true) Ok else Warn,
                    fontSize = 12.sp, textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth()
                )
            }

            Spacer(Modifier.height(14.dp))

            // ── 实时日志窗（内容区最后一块，跟着一起滚）──
            ScrollConsole(
                lines = state.lines,
                live = running,
                height = consoleH,
                isLight = isLight,
                modifier = Modifier.fillMaxWidth()
            )

            Spacer(Modifier.height(bottomReserve))
        }
    }

    // 撒花覆盖层：不挂手势，不会挡住下面的按钮
    CelebrationOverlay(celebrateToken)
    }

    /*
     * 固件不匹配确认弹窗。
     *
     * 只对"可降级"的不匹配弹出（机型不符走 fatal 分支，按钮直接禁用，
     * 连这个对话框都到不了）。用户确认后 mismatchAccepted=true，本次会话内
     * 不再打扰；重启 App 会重新问一次 —— 每次开机都要重新提权，重新确认
     * 一遍是合理的，不该被记住。
     */
    if (showMismatch && mismatch != null) {
        AlertDialog(
            onDismissRequest = { showMismatch = false },
            title = {
                Text(
                    mismatch.title,
                    fontWeight = FontWeight.Bold,
                    fontSize = 19.sp,
                )
            },
            text = {
                /*
                 * 正文配色。
                 *
                 * 原来统一用 0xFFC7C7CC（灰），在深色弹窗上对比度太低，
                 * 12.5sp 的灰字基本看不清。现在：
                 *   - 正文用主文字色（深色模式近白，浅色模式近黑）
                 *   - "当前 / 已定标"这类关键行加粗，让两边差异一眼可见
                 *   - 以"但也可能"开头的风险说明用警示橙，主动吸引注意
                 *   - 字号提到 14sp
                 */
                val bodyColor = if (isLight) Color(0xFF1C1C1E) else Color(0xFFF2F2F7)
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    mismatch.lines.forEach { line ->
                        when {
                            line.isBlank() -> Spacer(Modifier.height(6.dp))
                            line.startsWith("但也可能") -> Text(
                                line,
                                fontSize = 14.sp,
                                lineHeight = 20.sp,
                                color = Warn,
                                fontWeight = FontWeight.Medium,
                            )
                            line.contains("：") -> Text(
                                line,
                                fontSize = 14.sp,
                                lineHeight = 20.sp,
                                color = bodyColor,
                                fontWeight = FontWeight.Medium,
                            )
                            else -> Text(
                                line,
                                fontSize = 13.5.sp,
                                lineHeight = 19.sp,
                                color = bodyColor.copy(alpha = 0.85f),
                            )
                        }
                    }
                }
            },
            containerColor = if (isLight) Color(0xFFF7F7FA) else Color(0xFF24242A),
            titleContentColor = if (isLight) Color(0xFF1C1C1E) else Color(0xFFF2F2F7),
            textContentColor = if (isLight) Color(0xFF1C1C1E) else Color(0xFFF2F2F7),
            confirmButton = {
                TextButton(onClick = {
                    mismatchAccepted = true
                    showMismatch = false
                    openedOnce = true
                    onStart()
                }) {
                    Text(
                        "仍然继续",
                        color = Err,
                        fontWeight = FontWeight.Bold,
                        fontSize = 15.5.sp,
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { showMismatch = false }) {
                    Text(
                        "取消",
                        fontSize = 15.5.sp,
                        fontWeight = FontWeight.Medium,
                    )
                }
            },
        )
    }
}

// LiveConsole / prefixLine / consoleColor / Dot 已移除 ——
// 实时日志改由 ScrollConsole（卷轴）渲染，配色与前缀也统一到那里。

@Composable
private fun GlassCard(
    color: Color,
    content: @Composable () -> Unit
) {
    Box(
        Modifier
            .fillMaxWidth()
            .background(color, RoundedCornerShape(18.dp))
            .padding(horizontal = 16.dp, vertical = 12.dp)
    ) {
        Column { content() }
    }
}

/** 校验行：右侧带 ✓/✗。 */
@Composable
private fun CheckRow(
    label: String,
    value: String,
    ok: Boolean,
    ink: Color,
    sub: Color,
    hint: String? = null,
    valueColor: Color? = null,
) {
    Row(
        Modifier.fillMaxWidth().padding(vertical = 5.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, color = sub, fontSize = 13.sp)
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (hint != null) {
                Text(hint, color = Err.copy(alpha = 0.8f), fontSize = 10.sp)
                Spacer(Modifier.width(6.dp))
            }
            Text(
                value,
                color = valueColor ?: if (ok) ink else Err,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                textAlign = TextAlign.End
            )
            Spacer(Modifier.width(6.dp))
            Text(
                if (ok) "✓" else "✗",
                color = if (ok) Ok else Err,
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

/** 主按钮：运行中显示呼吸光晕 + 进度环。 */
@Composable
private fun PulsingButton(
    text: String,
    running: Boolean,
    enabled: Boolean,
    accent: Color,
    onClick: () -> Unit
) {
    val transition = rememberInfiniteTransition(label = "pulse")
    val pulse by transition.animateFloat(
        initialValue = 0.35f,
        targetValue = 0.85f,
        animationSpec = infiniteRepeatable(tween(1400), RepeatMode.Reverse),
        label = "alpha"
    )
    val glowAlpha = if (running) pulse else 0f

    Box(
        Modifier
            .fillMaxWidth()
            .height(54.dp)
            .background(
                Brush.horizontalGradient(
                    listOf(accent.copy(alpha = 0.94f), accent.copy(alpha = 0.74f))
                ),
                RoundedCornerShape(28.dp)
            )
            .alpha(if (enabled) 1f else 0.4f)
            .then(if (enabled) Modifier.clickableNoRipple(onClick) else Modifier),
        contentAlignment = Alignment.Center
    ) {
        if (running) {
            Box(
                Modifier.fillMaxSize().background(
                    accent.copy(alpha = glowAlpha * 0.35f),
                    RoundedCornerShape(28.dp)
                )
            )
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (running) {
                CircularProgressIndicator(
                    modifier = Modifier.size(17.dp),
                    color = Color.White,
                    strokeWidth = 2.dp
                )
                Spacer(Modifier.width(9.dp))
            }
            Text(text, color = Color.White, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

/**
 * 提权成功撒花：72 片彩纸从屏幕中下部向上喷出再落下 + 3 个 🎉 上浮。
 * token 每次 +1 重放一次；2.6s 后 progress=1，图层不再绘制。
 * 纯绘制层，不挂任何点击/手势。
 */
private val ConfettiColors = listOf(
    Color(0xFFFF453A), Color(0xFFFF9F0A), Color(0xFFFFD60A),
    Color(0xFF30D158), Color(0xFF0A84FF), Color(0xFFBF5AF2), Color(0xFFFF375F),
)

private fun confettiHash(i: Int, salt: Float): Float {
    val v = kotlin.math.sin(i * 12.9898f + salt * 78.233f) * 43758.5453f
    return v - kotlin.math.floor(v)
}

@Composable
private fun CelebrationOverlay(token: Int) {
    if (token <= 0) return
    val progress = remember { Animatable(0f) }
    LaunchedEffect(token) {
        progress.snapTo(0f)
        progress.animateTo(1f, animationSpec = tween(2600, easing = LinearEasing))
    }
    val p = progress.value
    if (p >= 1f) return

    val a = (1f - p * p).coerceIn(0f, 1f)

    Canvas(Modifier.fillMaxSize()) {
        val w = size.width
        val h = size.height
        val originX = w * 0.5f
        val originY = h * 0.70f
        val t = p * 2.6f
        repeat(72) { i ->
            val spread = -1f + 2f * confettiHash(i, 1f)
            val speed = 0.72f + 0.58f * confettiHash(i, 2f)
            val x = originX + spread * w * 0.36f * t +
                kotlin.math.sin(t * 7f + i) * w * 0.012f
            val y = originY - speed * h * 0.66f * t + 0.5f * (h * 0.58f) * t * t
            if (y < -40f || y > h + 40f) return@repeat
            val c = ConfettiColors[i % ConfettiColors.size].copy(alpha = a)
            val sz = 7f + 10f * confettiHash(i, 3f)
            if (i % 3 == 0) {
                drawCircle(color = c, radius = sz * 0.42f, center = Offset(x, y))
            } else {
                drawRect(color = c, topLeft = Offset(x, y), size = Size(sz * 0.62f, sz))
            }
        }
    }

    Box(Modifier.fillMaxSize()) {
        repeat(3) { i ->
            Text(
                "🎉",
                fontSize = (30 + i * 8).sp,
                modifier = Modifier
                    // 先锚到屏幕中心，再向上飘；直接给负 offset 会把 emoji
                    // 推到屏幕外（Box 默认 TopStart），三个 🎉 就看不见了
                    .align(Alignment.Center)
                    .offset(
                        x = ((i - 1) * 92).dp,
                        y = (150f - p * 430f - i * 34f).dp
                    )
                    .alpha(a)
            )
        }
    }
}

private fun Modifier.clickableNoRipple(onClick: () -> Unit): Modifier = composed {
    val source = remember { MutableInteractionSource() }
    clickable(interactionSource = source, indication = null, onClick = onClick)
}

private fun fmtUptime(ms: Long): String {
    if (ms <= 0) return "—"
    val s = ms / 1000
    return when {
        s < 60 -> "${s}s"
        s < 3600 -> "${s / 60}m${(s % 60).toString().padStart(2, '0')}s"
        else -> "${s / 3600}h${((s % 3600) / 60).toString().padStart(2, '0')}m"
    }
}
