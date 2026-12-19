package com.k.roottimer.ui

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.PI
import kotlin.math.cos

/* ────────────────────────────────────────────────────────────
 * 实时日志窗口（纯黑终端风）
 *
 * 从卷轴改回最早那版：mac 风格窗口 —— 三色点 + 标题 + 等宽日志。
 * 展开动画保留：收起时只剩标题栏，展开后露出日志正文。
 *
 * 配色沿用 dzi1 那套分级着色：
 *   绿=成功 / 红=失败 / 蓝=内核动作 / 黄=等待 / 灰=常规
 * ──────────────────────────────────────────────────────────── */

/*
 * 两套配色。
 *
 * 深色模式原来的窗口底 #0A0A0B 和页面背景 #111114 只差 7 个色阶，
 * 在屏幕上看就是糊成一块黑。现在：
 *   · 页面背景抬到 #1C1C21（带一点蓝调，不再死黑）
 *   · 窗口用略深的 #16161A + 1dp 描边 + 内阴影，从背景里"浮"起来
 * 浅色模式沿用原来的近黑终端（白底上需要强对比）。
 */
private val TermBgDark = Color(0xFF22222A)
private val TermBarDark = Color(0xFF2C2C36)
private val TermLineDark = Color(0xFF3A3A46)
private val TermBorderDark = Color(0xFF45454F)

private val TermBgLight = Color(0xFF0A0A0B)
private val TermBarLight = Color(0xFF1A1A1D)
private val TermLineLight = Color(0xFF2A2A2E)

private val DotRed = Color(0xFFFF5F57)
private val DotYellow = Color(0xFFFEBC2E)
private val DotGreen = Color(0xFF28C840)

private val InkGreen = Color(0xFF4ADE80)
private val InkRed = Color(0xFFFF6B6B)
private val InkBlue = Color(0xFF6CB6FF)
private val InkAmber = Color(0xFFFFC66D)
private val InkGrey = Color(0xFF8E8E93)
private val InkBlack = Color(0xFFE5E5EA)

private val BAR_H = 30.dp

/**
 * 实时日志窗：mac 风格终端，常显，无折叠。
 *
 * 最初那版就是这个形态 —— 三色点标题栏 + 等宽彩色日志，
 * 一直显示在页面底部，不随按钮展开/收起。
 *
 * @param height 窗口总高（含标题栏）
 */
@Composable
fun ScrollConsole(
    lines: List<String>,
    live: Boolean,
    height: Dp,
    isLight: Boolean,
    modifier: Modifier = Modifier,
) {
    val bg = if (isLight) TermBgLight else TermBgDark
    val bar = if (isLight) TermBarLight else TermBarDark
    val line = if (isLight) TermLineLight else TermLineDark
    val border = if (isLight) Color.Transparent else TermBorderDark
    Column(
        modifier
            .fillMaxWidth()
            .height(height)
            .clip(RoundedCornerShape(12.dp))
            .background(bg)
            .then(
                if (isLight) Modifier
                else Modifier.border(1.dp, border, RoundedCornerShape(12.dp))
            )
    ) {
        // ── 标题栏 ──
        Box(
            Modifier
                .fillMaxWidth()
                .height(BAR_H)
                .background(bar)
        ) {
            /*
             * 三色点：跑马灯。
             *
             * 原来三个点常亮，静态得像装饰。改成依次点亮 —— 一个相位循环
             * (0..1)，每个点在自己的时间窗里变亮，其余变暗，看起来就是
             * 红→黄→绿一个接一个追着闪，和终端"正在跑"的感觉一致。
             *
             * 只在 live（运行中）时闪；空闲时保持常亮，免得待机也在动。
             */
            MarathonDots(
                live = live,
                modifier = Modifier
                    .align(Alignment.CenterStart)
                    .padding(start = 12.dp)
            )

            Row(
                Modifier.align(Alignment.Center),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (live) {
                    PulsingDot(DotGreen)
                    Spacer(Modifier.width(6.dp))
                }
                Text(
                    text = "实时日志",
                    color = Color(0xFFB8B8BE),
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.Medium
                )
            }
        }

        // 分隔线
        Box(Modifier.fillMaxWidth().height(1.dp).background(line))

        // ── 正文：占满剩余高度 ──
        Box(Modifier.fillMaxWidth().weight(1f).clipToBounds()) {
            if (lines.isEmpty()) {
                /*
                 * ★ 提示语贴顶部，不居整个窗口正中。
                 *
                 *   窗口高度是「屏幕的 72%」，正中大约在屏幕中线偏下，
                 *   而用户第一眼看到的是窗口顶部那一段 —— 居中的话
                 *   打开 App 会先看到一片空白，不知道窗口是空的还是坏了。
                 *   放顶部，一进去就能看见。
                 */
                Text(
                    "[i] 等待开始",
                    color = InkGrey.copy(alpha = 0.65f),
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.padding(start = 12.dp, top = 8.dp)
                )
            } else {
                ScrollLogBody(lines = lines)
            }
        }
    }
}

/**
 * 跑马灯三色点。
 *
 * 一个 1.8 秒的循环，三个点错开 1/3 相位依次点亮。
 * 亮的定义：尺寸放大 + 完全不透明；暗的时候缩回原尺寸 + 半透明。
 *
 * ★ 一直闪，不区分运行/空闲。
 *   原来只在 live 时闪，但用户基本看不到 —— 因为一旦开始跑，
 *   日志窗就被顶到屏幕外了，等回来时又已经结束。常亮反而更像
 *   "终端在待命"。运行中让闪烁节奏快一点做区分。
 */
@Composable
private fun MarathonDots(live: Boolean, modifier: Modifier = Modifier) {
    val colors = listOf(DotRed, DotYellow, DotGreen)

    val phase = remember { Animatable(0f) }
    LaunchedEffect(live) {
        phase.snapTo(0f)
        phase.animateTo(
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                // 空闲 1.8s 一圈，运行中 1.1s 一圈（更快 = 更"忙"）
                animation = tween(if (live) 1100 else 1800, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            )
        )
    }

    Row(
        modifier,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        colors.forEachIndexed { i, c ->
            val p = phase.value
            // 把循环切成 3 段，第 i 个点在 [i/3, (i+1)/3) 区间最亮
            val local = ((p - i / 3f) + 1f) % 1f
            // 亮度：中间最亮，两端最暗。用 1-cos 做平滑呼吸
            val bright = ((1f - cos(local * 2f * PI)).toFloat() / 2f)
            val alpha = 0.28f + 0.72f * bright
            val scale = 0.82f + 0.18f * bright
            Box(
                Modifier
                    .size(9.dp)
                    .graphicsLayer {
                        this.alpha = alpha
                        scaleX = scale
                        scaleY = scale
                    }
                    .background(c.copy(alpha = 0.85f + 0.15f * alpha), CircleShape)
            )
        }
    }
}

/** 标题里的小绿点：呼吸闪烁，表示"正在实时接收"。 */
@Composable
private fun PulsingDot(c: Color) {
    val a = remember { Animatable(1f) }
    LaunchedEffect(Unit) {
        a.animateTo(
            0.25f,
            animationSpec = infiniteRepeatable(
                animation = tween(750, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            )
        )
    }
    Box(Modifier.size(6.dp).graphicsLayer { alpha = a.value }.background(c, CircleShape))
}

/** 日志正文：等宽字体 + 分级着色 + 自动跟底。 */
@Composable
private fun ScrollLogBody(lines: List<String>) {
    val listState = rememberLazyListState()

    /*
     * 自动跟底：判据是「用户当前是否在底部」（lastVisibleItem.index >= total-1）。
     *   · 用户在底部 → 跟底（新行到达就把视图拉到最后一行）
     *   · 用户上滑查看历史 → followTail=false，停止跟底
     *   · 用户滑回底部 → followTail=true，恢复跟底
     * 这是日志列表内部的跟底，与首页「点开始后一次性滚到底」是两回事，互不干扰。
     */
    var followTail by remember { mutableStateOf(true) }

    // 用户拖动时更新跟底开关
    LaunchedEffect(listState) {
        snapshotFlow {
            val info = listState.layoutInfo
            val total = info.totalItemsCount
            if (total == 0) true
            else {
                val last = info.visibleItemsInfo.lastOrNull()
                last == null || last.index >= total - 1
            }
        }.collect { atBottom ->
            // 只在"用户不在底部"时关掉跟底；回到底部就打开
            followTail = atBottom
        }
    }

    /*
     * 新行到达：如果还在跟底，立刻滚到最后一行。
     * 用 layoutInfo.totalItemsCount 作为前置条件，避免 lines.size 与
     * LazyColumn 实际项数不一致时滚到越界位置。
     */
    LaunchedEffect(lines.size) {
        if (lines.isEmpty() || !followTail) return@LaunchedEffect
        val target = listState.layoutInfo.totalItemsCount - 1
        if (target >= 0) listState.scrollToItem(target.coerceAtLeast(lines.size - 1))
    }

    /*
     * 只保留垂直滚动：长行自动折行，不做横向滚动。
     * 横向滚动会与三页的左右滑动手势冲突（手指横滑被日志吃掉、切不了页），
     * 而且自动换行后本就不需要横向滚。
     */
    LazyColumn(
        state = listState,
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 12.dp, vertical = 8.dp)
    ) {
        // key 用行内容+下标：内容可能重复，纯内容会撞 key；纯下标在头部截断时会错位
        itemsIndexed(lines, key = { i, l -> "$i-$l" }) { _, line ->
            Text(
                text = scrollPrefix(line),
                color = scrollColor(line),
                fontSize = 10.5.sp,
                lineHeight = 15.5.sp,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier.padding(vertical = 0.5.dp)
            )
        }
    }
}

/** 日志级别前缀（对齐 dzi1 那套终端写法）。 */
private fun scrollPrefix(line: String): String {
    val s = line.lowercase()
    return when {
        line.startsWith("──") || line.startsWith("══") -> line
        s.contains("ksu_loaded") || s.contains("hit=1") || s.contains("uid=0") ||
            s.contains("✅") || s.contains("✓") -> "[+] $line"
        s.contains("fastfail") || s.contains("parking") || s.contains("failed") ||
            s.contains("kernel_dirty_freeze") || s.contains("内核已脏") ||
            s.contains("✗") || s.contains("错误") -> "[!] $line"
        s.contains("冷却") || s.contains("负载") || s.contains("等待") -> "[~] $line"
        else -> "[i] $line"
    }
}

/** 语义配色：绿=成功 / 红=失败 / 蓝=内核动作 / 黄=等待 / 灰=常规。 */
private fun scrollColor(line: String): Color {
    val s = line.lowercase()
    return when {
        s.contains("ksu_loaded") || s.contains("hit=1") || s.contains("uid=0") ||
            s.contains("✅") || s.contains("✓") -> InkGreen
        s.contains("fastfail") || s.contains("parking") || s.contains("failed") ||
            s.contains("kernel_dirty_freeze") || s.contains("内核已脏") ||
            s.contains("✗") || s.contains("错误") -> InkRed
        s.contains("burst") || s.contains("plant") || s.contains("umh") -> InkBlue
        s.contains("冷却") || s.contains("负载") || s.contains("等待") ||
            s.contains("uptime") -> InkAmber
        line.startsWith("──") || line.startsWith("══") -> InkGrey.copy(alpha = 0.6f)
        else -> InkBlack
    }
}
