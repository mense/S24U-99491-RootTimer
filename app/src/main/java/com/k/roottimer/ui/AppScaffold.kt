package com.k.roottimer.ui

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.PagerDefaults
import androidx.compose.foundation.pager.PagerState
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.text.BasicText
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Article
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.Info
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.nestedscroll.NestedScrollConnection
import androidx.compose.ui.input.nestedscroll.NestedScrollSource
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.kyant.backdrop.backdrops.layerBackdrop
import com.kyant.backdrop.backdrops.rememberLayerBackdrop
import com.kyant.backdrop.catalog.components.LiquidBottomTab
import com.kyant.backdrop.catalog.components.LiquidBottomTabs
import kotlin.math.roundToInt
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.job
import kotlinx.coroutines.launch

private data class TabDef(val label: String, val icon: ImageVector)

private val TABS = listOf(
    TabDef("主页", Icons.Rounded.Bolt),
    TabDef("日志", Icons.AutoMirrored.Rounded.Article),
    TabDef("关于", Icons.Rounded.Info),
)

/**
 * 切页 spring —— 低刚度 + 轻微欠阻尼，落位带一点回弹惯性（KSU 管理器式手感）。
 *
 * 上一版误用了 spring(1f, 1000f, 0.001f)：刚度 1000 太高、又完全临界阻尼，
 * 几乎"瞬移到位"，和手写 Animatable 观感无差别。这里降到 stiffness 380、
 * dampingRatio 0.92（轻微过冲后回稳），fling 落位有明显的惯性衰减过程。
 * 底栏 pill 现在由 pagerProgress 逐帧驱动，自动跟着这套 spring 走，无需再参数对齐。
 */
private val PagerSpring = spring(0.92f, 380f, 0.001f)

/**
 * 滚动累加位移阈值（px）。
 *
 * 用"跨帧累加"而不是"每帧判定"：慢速滚动每帧只有 2~5px，
 * 单帧阈值会把所有慢滑都过滤掉，看起来就像底栏完全不响应。
 */
private const val SCROLL_HIDE_THRESHOLD_PX = 24f

/**
 * KSU 管理器同款的主 Pager 状态机（照搬 MainPagerState）。
 *
 * 存在的意义：底栏点击与内容横滑是两条独立的输入，如果不加仲裁就会互相触发，
 * 形成「点击→动画→currentPage 变→回调→再动画」的循环。
 * 这里用 isNavigating 标志区分「程序驱动的动画」与「用户手势驱动的滑动」：
 *  - animateToPage：程序驱动（底栏点击/外部设置），立刻把 selectedPage 推到目标，
 *    动画期间 currentPage 的变化不再回写 selectedPage；
 *  - syncPage：用户手势驱动（内容横滑），动画没在跑时才把 selectedPage 同步到 currentPage。
 *
 * 于是 selectedPage 永远只有一个写入方，观感上就是「底栏 pill 在滑过半页时跳到新格 + spring」，
 * 与 KSU 管理器完全一致。
 */
private class MainPagerState(
    val pagerState: PagerState,
    private val coroutineScope: kotlinx.coroutines.CoroutineScope,
) {
    var selectedPage by mutableIntStateOf(pagerState.currentPage)
        private set

    var isNavigating by mutableStateOf(false)
        private set

    private var navJob: Job? = null

    fun animateToPage(targetIndex: Int) {
        if (targetIndex == selectedPage) return

        navJob?.cancel()
        selectedPage = targetIndex
        isNavigating = true

        navJob = coroutineScope.launch {
            val myJob = coroutineContext.job
            try {
                pagerState.animateScrollToPage(targetIndex, animationSpec = PagerSpring)
            } finally {
                if (navJob == myJob) {
                    isNavigating = false
                    if (pagerState.currentPage != targetIndex) {
                        selectedPage = pagerState.currentPage
                    }
                }
            }
        }
    }

    fun syncPage() {
        if (!isNavigating && selectedPage != pagerState.currentPage) {
            selectedPage = pagerState.currentPage
        }
    }
}

@Composable
private fun rememberMainPagerState(
    pagerState: PagerState,
    coroutineScope: kotlinx.coroutines.CoroutineScope = rememberCoroutineScope(),
): MainPagerState = remember(pagerState, coroutineScope) {
    MainPagerState(pagerState, coroutineScope)
}

/**
 * 主界面骨架：KSU 管理器式 HorizontalPager 内容层 + 液态玻璃悬浮底栏。
 *
 * 铁律（来自 Kyant0/AndroidLiquidGlass 移植包，错一条就出胶囊飘出/残影/重影）：
 *  1. layerBackdrop 全页面只挂一处，且挂在常驻容器上 —— 否则拖拽 pill 时采样坐标基准不一致。
 *  2. 底栏三层几何不能改；tab content 不要按 selected 自己画蓝（蓝是层2 tint + 层3 折射出来的）。
 *  3. 宽度写在 LiquidBottomTabs 外层；3 个 tab = (76*3+8) = 236dp。
 */
@Composable
fun AppScaffold(
    selectedTab: Int,
    onTabSelected: (Int) -> Unit,
    isLight: Boolean,
    barAutoHide: Boolean,
    content: @Composable (Int) -> Unit,
) {
    val backdrop = rememberLayerBackdrop()
    /*
     * 深色背景不要用纯黑 #111114 ——
     * 那样和日志窗口 #16161A 几乎贴在一起，整块糊成一片。
     * 抬到 #1C1C21（微带蓝），窗口才有"浮在背景上"的层次。
     */
    val surface = if (isLight) Color(0xFFF5F5F7) else Color(0xFF1C1C21)
    val labelColor = if (isLight) Color.Black.copy(alpha = 0.55f)
    else Color.White.copy(alpha = 0.9f)

    /*
     * 底栏显隐：完全由下层内容的滚动方向驱动，不挂固定热区手势层。
     *
     * 三个页面（主页 / 日志 / 关于）都是 verticalScroll 或 LazyColumn，
     * 滚动量会经 nestedScroll 派发到内容层这个连接上：
     *   · 手指上滑、往下浏览（consumed.y < 0）→ 收起
     *   · 反向回滚（consumed.y > 0）→ 呼出
     * 停手保持当前状态（黏性），不自动弹回。
     */
    var barHidden by remember { mutableStateOf(false) }
    // 切页复位：在可滚动页收起后切到内容不足一屏的页，底栏要能自己回来
    LaunchedEffect(selectedTab) { barHidden = false }
    // 关掉开关时强制常驻，并清掉残留的隐藏态
    LaunchedEffect(barAutoHide) { if (!barAutoHide) barHidden = false }

    val scrollConnection = remember(barAutoHide) {
        object : NestedScrollConnection {
            // 累加器放在连接对象里，避免每次滚动都触发整棵 UI 树重组
            private var acc = 0f

            override fun onPostScroll(
                consumed: Offset,
                available: Offset,
                source: NestedScrollSource,
            ): Offset {
                if (!barAutoHide) return Offset.Zero
                val dy = consumed.y
                if (dy == 0f) {
                    /*
                     * 已经滚到顶/底时内容消费不到距离，但手指还在往回滑。
                     * 尤其"滚到最上面还想把底栏叫回来"这一下，consumed 恒为 0，
                     * 只看 consumed 就会永远唤不回来。available 是没被消费掉的
                     * 那部分，正值代表用户正在往回拉。
                     */
                    if (available.y > 0f) barHidden = false
                    return Offset.Zero
                }
                // 反向时回拨累加，避免来回抖动误触发
                if (acc * dy < 0f) acc = 0f
                acc += dy
                if (acc <= -SCROLL_HIDE_THRESHOLD_PX) {
                    barHidden = true
                    acc = 0f
                } else if (acc >= SCROLL_HIDE_THRESHOLD_PX) {
                    barHidden = false
                    acc = 0f
                }
                return Offset.Zero
            }
        }
    }

    val density = LocalDensity.current.density
    val barOffset by animateFloatAsState(
        // 开关关掉时无视 barHidden —— 否则关了开关底栏还藏着，没法用
        targetValue = if (barHidden && barAutoHide) 1f else 0f,
        animationSpec = tween(durationMillis = 260, easing = FastOutSlowInEasing),
        label = "barHide"
    )

    /*
     * ================= KSU 管理器式页面切换 =================
     *
     * 内容层不再手写 Animatable + detectHorizontalDragGestures 平推，
     * 改用 Compose Foundation 的 HorizontalPager（KSU Manager 主线同款）：
     *  - 整页跟手横滑、fling 惯性吸附，边缘不回弹（overscrollEffect = null）；
     *  - 相邻页预渲染（beyondViewportPageCount = 1），滑过去不白屏；
     *  - 吸附动画用 PagerSpring，与底栏 pill 的 spring 同参数 → 观感是一个整体。
     *
     * 手势不冲突：底栏 pill 的手势层在自己独立的 Box 里、z 序最高，
     * 落在底栏 64dp 区域的触摸被它消费；其余区域的横滑交给 HorizontalPager。
     */
    val pagerState = rememberPagerState(initialPage = selectedTab, pageCount = { TABS.size })
    val mainPagerState = rememberMainPagerState(pagerState)

    // 用户手势横滑：currentPage 变化（滑过半页）时同步底栏选中格
    LaunchedEffect(pagerState) {
        snapshotFlow { pagerState.currentPage }
            .distinctUntilChanged()
            .collect { mainPagerState.syncPage() }
    }

    // 底栏选中格变化 → 回显给外部（MainActivity 的 tab 只作状态镜像，不再驱动动画）
    LaunchedEffect(mainPagerState.selectedPage) {
        if (mainPagerState.selectedPage != selectedTab) {
            onTabSelected(mainPagerState.selectedPage)
        }
    }

    // 外部主动改选中页（预留：如未来加快捷入口）→ 若与内部不一致则动画过去
    LaunchedEffect(selectedTab) {
        if (selectedTab != mainPagerState.selectedPage && !mainPagerState.isNavigating) {
            mainPagerState.animateToPage(selectedTab)
        }
    }

    // 底栏点击 / 拖 pill 落格 → 驱动 pager 动画到目标页
    val onBarTabSelected: (Int) -> Unit = { index ->
        mainPagerState.animateToPage(index)
        // 点当前 tab（drag 没动）时 animateToPage 会 early return，
        // 这里补一次回显，保证「点当前页」也有反馈（不刷新内容，仅同步状态）
        if (index == mainPagerState.selectedPage && index != selectedTab) {
            onTabSelected(index)
        }
    }

    val pagerFling = PagerDefaults.flingBehavior(
        state = pagerState,
        snapAnimationSpec = PagerSpring,
    )

    Box(Modifier.fillMaxSize()) {
        // 内容层：被底栏折射的采样源，必须常驻、只有这一处 layerBackdrop
        BoxWithConstraints(
            Modifier
                .fillMaxSize()
                .nestedScroll(scrollConnection)
                .layerBackdrop(backdrop)
                .background(surface)
                .clipToBounds()
        ) {
            HorizontalPager(
                state = pagerState,
                modifier = Modifier.fillMaxSize(),
                beyondViewportPageCount = 1,
                overscrollEffect = null,
                flingBehavior = pagerFling,
            ) { page ->
                content(page)
            }
        }

        // 悬浮底栏
        Box(
            Modifier
                .align(Alignment.BottomCenter)
                .width(236.dp)
                .padding(bottom = 16.dp)
                /*
                 * 位移 = 自身高度 + 底部留白，刚好整个滑出可视区。
                 * 用 offset 而不是 AnimatedVisibility：后者会触发组合重建，
                 * 底栏一重建 LiquidBottomTabs 的折射面就要重新采样，
                 * 收起/呼出时会闪一下。offset 只改绘制位置，不重建。
                 */
                .offset { IntOffset(0, (barOffset * 96 * density).roundToInt()) }
        ) {
            LiquidBottomTabs(
                selectedTabIndex = { mainPagerState.selectedPage },
                onTabSelected = onBarTabSelected,
                backdrop = backdrop,
                tabsCount = TABS.size,
                cornerRadius = 50.dp,
                modifier = Modifier.fillMaxWidth(),
                /*
                 * ★ 底栏 pill 逐帧跟手：currentPage + 当前页内偏移 = 连续进度。
                 * 横滑时内容页与 pill 同步移动，松手后一起被 PagerSpring 吸附，
                 * 这就是之前缺的"滑动和底栏联动"。
                 */
                pagerProgress = {
                    pagerState.currentPage.toFloat() + pagerState.currentPageOffsetFraction
                }
            ) {
                TABS.forEachIndexed { index, tab ->
                    LiquidBottomTab(onClick = { onBarTabSelected(index) }) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.Center
                        ) {
                            Image(
                                imageVector = tab.icon,
                                contentDescription = null,
                                colorFilter = ColorFilter.tint(labelColor),
                                modifier = Modifier.size(24.dp)
                            )
                            Spacer(Modifier.height(3.dp))
                            BasicText(
                                text = tab.label,
                                style = TextStyle(
                                    color = labelColor,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Medium
                                )
                            )
                        }
                    }
                }
            }
        }
    }
}
