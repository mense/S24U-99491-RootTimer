package com.kyant.backdrop.catalog.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.EaseOut
import androidx.compose.animation.core.spring
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.Dp
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.util.fastCoerceIn
import androidx.compose.ui.util.fastRoundToInt
import androidx.compose.ui.util.lerp
import com.kyant.backdrop.Backdrop
import com.kyant.backdrop.backdrops.layerBackdrop
import com.kyant.backdrop.backdrops.rememberCombinedBackdrop
import com.kyant.backdrop.backdrops.rememberLayerBackdrop
import com.kyant.backdrop.catalog.utils.DampedDragAnimation
import com.kyant.backdrop.catalog.utils.InteractiveHighlight
import com.kyant.backdrop.drawBackdrop
import com.kyant.backdrop.effects.blur
import com.kyant.backdrop.effects.colorControls
import com.kyant.backdrop.effects.lens
import com.kyant.backdrop.highlight.Highlight
import com.kyant.backdrop.shadow.InnerShadow
import com.kyant.backdrop.shadow.Shadow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.math.abs
import kotlin.math.sign

/**
 * 液态玻璃胶囊底栏（Kyant0/AndroidLiquidGlass 移植）。
 *
 * ## 🔴 改动前必读：三层几何不要动
 *
 * 本组件用三层叠加合成「选中蓝」与「按压放大透镜」：
 * - **层1（可见 dock，64dp）**：画白字 + 玻璃背景。有 `layerBlock`；content **不加任何
 *   scale provider**（用默认 `1f`）。
 * - **层2（不可见染蓝层，56dp，alpha 0）**：整层 `ColorFilter.tint(accentColor)`，
 *   被录进 `tabsBackdrop`，供层3 折射 → 屏幕上的蓝字。
 *   其 content scale = `LocalLiquidBottomTabScale provides { lerp(1f, 1.2f, pressProgress) }`，
 *   **且绝对不要给它加 `layerBlock`**。
 * - **层3（选中 pill，56dp）**：`rememberCombinedBackdrop(backdrop, tabsBackdrop)` 折射出蓝，
 *   `lens(10dp, 14dp) * pressProgress` + 色散；有 layerBlock（pill 位移）。
 *
 * ### ⚠️ 已知陷阱：给层2 加 layerBlock → 磨砂层分层 / 蓝白字不重叠
 * 层2 已有 1.2x 的 content 放大，若再补一段 layerBlock 就是**双重缩放**，蓝字位置会跑偏。
 * 本包 v1.40~v1.59 曾误判为"两层必须严格同变换"并照此修改，结果反复出问题四轮；
 * v1.60 撤掉全部自创改动、回归原版几何后彻底解决（真机验证）。
 *
 * **"两层倍率不同"不会导致重影**：层1 的 layerBlock 只缩放可见 dock 的外框与背景，
 * **不作用于 content**；层2 的蓝字被 pill 的 rail profile 限制在胶囊内，视觉上天然重合。
 *
 * 自检：本文件 `grep -n layerBlock` 应为 **2 处**（层1 + 层3）。若是 3 处，说明已踩坑。
 *
 * ## ★【本包增强】手势层：任意 tab 按住都能拖拽（原版只能拖选中的那个）
 *
 * 原版把按压/拖拽手势挂在**层3 pill** 上，而 pill 静止时只有 1/tabsCount 宽、且只落在当前选中
 * tab 的位置 → 按住其它 tab 拖动毫无反应。本包在文件末尾增设一条**覆盖整条 dock 的透明手势层**
 * （满宽 × 64dp，与层1 同尺寸同位置、z 序最高），并在 `onDragStarted` 里按按下点反算 tab index、
 * 先把 pill 定位过去再开始相对拖动，于是任意 tab 按住都能直接左右拖。
 * 详见文件末尾手势层处的注释（含「为什么不能挂在层1」）。**不要把它挪回 pill。**
 *
 * 与官方原版的**合法差异共三项**：① `Capsule()` → `RoundedCornerShape(percent=50)`（等价，
 * 因本包未引入 `com.kyant.shapes`）；② 形参化（默认值 = 原版，供设置页滑杆调节）；
 * ③ 手势层增强（见上）。三项都不改变默认观感，只扩展能力。
 */
@Composable
fun LiquidBottomTabs(
    selectedTabIndex: () -> Int,
    onTabSelected: (index: Int) -> Unit,
    backdrop: Backdrop,
    tabsCount: Int,
    modifier: Modifier = Modifier,
    // 胶囊圆角。语义是 **shape 的 percent 百分比**（不是 dp）：
    // 50 = Capsule（= 原版形状，默认值），调小则 dock/pill 从胶囊变为圆角矩形。
    // 之所以用 Dp 承载百分比数值，是为了与「原版 useCapsule」的默认值 50 保持接口一致。
    cornerRadius: Dp = 50.dp,
    containerAlpha: Float = 0.4f,
    blurRadius: Dp = 8f.dp,
    refractionHeight: Dp = 24f.dp,
    refractionAmount: Dp = 24f.dp,
    saturation: Float = 1.5f,
    chromaticAberration: Boolean = true,
    depthEffect: Boolean = false,
    pressLensHeight: Dp = 10f.dp,
    pressLensAmount: Dp = 14f.dp,
    // ★★★ 追加（MomoClean 注入场景必需）：强制指定"浅色/深色"判定。
    //   原版用 `!isSystemInDarkTheme()` 读**系统主题**，但宿主 App（陌陌）可能用
    //   `ui_night_mode` 自行强制浅色/深色 ⇒ 系统判定与实际观感不一致
    //   （实测：系统暗色 + 陌陌浅色界面 ⇒ 判成深色 ⇒ 静态底表面画 White@0.1，
    //    在浅色玻璃上就是一层白；用户报"点按颜色变成指示器静止时候的白色"）。
    //   null = 保持原版行为（读系统主题），非 null = 由调用方指定。
    forceLight: Boolean? = null,
    // ★ 外部连续进度（0..tabsCount-1，浮点）。提供时 pill 的视觉位置在「内容横滑期间」
    //   由此驱动（逐帧跟手）；底栏自身的单击/拖拽手势保持原样可用，两种手势源按状态仲裁：
    //   底栏拖拽中 → pill 读内部 drag 值；否则 → 读 pager 进度。松手交接时等 pager 追上再切，
    //   避免 pill 回跳。null = 完全用原版内部 drag 值（无外部联动）。
    pagerProgress: (() -> Float)? = null,
    content: @Composable RowScope.() -> Unit
) {
    val isLightTheme = forceLight ?: !isSystemInDarkTheme()
    val accentColor =
        if (isLightTheme) Color(0xFF0088FF)
        else Color(0xFF0091FF)
    val containerColor =
        if (isLightTheme) Color(0xFFFAFAFA).copy(containerAlpha)
        else Color(0xFF121212).copy(containerAlpha)

    val tabsBackdrop = rememberLayerBackdrop()

    BoxWithConstraints(
        modifier,
        contentAlignment = Alignment.CenterStart
    ) {
        val density = LocalDensity.current
        val tabWidth = with(density) {
            (constraints.maxWidth.toFloat() - 8f.dp.toPx()) / tabsCount
        }

        val offsetAnimation = remember { Animatable(0f) }
        val panelOffset by remember(density) {
            derivedStateOf {
                val fraction = (offsetAnimation.value / constraints.maxWidth).fastCoerceIn(-1f, 1f)
                with(density) {
                    4f.dp.toPx() * fraction.sign * EaseOut.transform(abs(fraction))
                }
            }
        }

        val isLtr = LocalLayoutDirection.current == LayoutDirection.Ltr
        val animationScope = rememberCoroutineScope()
        var currentIndex by remember(selectedTabIndex) {
            mutableIntStateOf(selectedTabIndex())
        }
        // 【任意 tab 都能拖拽】拖拽累加器：
        //   [0] = 按下点对应的 tab index（拖拽起点），[1] = 本次拖拽累计横向位移（px）
        //
        // 为什么不能沿用原版「targetValue + dragAmount」的累加方式：
        //   updateValue() 内部是 `animationScope.launch { valueAnimation.animateTo(targetValue) }`
        //   —— targetValue 是**在协程里**才被设置的。于是在 onDragStarted 里刚想设定起点，
        //   紧接着（同一帧同步调用）的 onDrag 会读到**还没更新的旧 targetValue**，
        //   再 updateValue(旧值 + 位移) 就把起点覆盖回原位置。
        //   实测表现：按住「历史」拖到「设置」，胶囊只从「定位」走到「点位」（= 从旧值 0 起算）。
        // 改为在 onDragStarted 记录锚点、onDrag 用「锚点 + 累计位移」计算目标值，与协程时序无关。
        val dragState = remember { FloatArray(2) }

        /*
         * ★ 手势源仲裁：底栏 pill 只有一条视觉位置，但有两套输入源会写它——
         *   ① 内容区 HorizontalPager 横滑（外部 pagerProgress）
         *   ② 底栏自身的单击/拖拽（内部 dampedDragAnimation）
         * 之前为了做①把②的手势层摘掉了，导致底栏点击/拖拽全废。
         * 现在用 barDragging 标记把两者并存：
         *   - 底栏按下/拖拽中 → 视觉读内部值（跟手指）；
         *   - 松手后 pager 开始动画过来 → 视觉继续读内部值，直到 pager 追上（误差 < 半格 5%）才切回外部值，
         *     这样交接时 pill 位置连续、不回跳。
         */
        var barDragging by remember { mutableStateOf(false) }
        var handoffToPager by remember { mutableStateOf(false) }
        // dampedDragAnimation 只在 animationScope 变化时重建；回调里若直接读 pagerProgress，
        // 会捕获首次重组时的旧值。用 rememberUpdatedState 保证每次拖拽读到的都是最新参数。
        val pagerProgressLatest by rememberUpdatedState(pagerProgress)

        val dampedDragAnimation = remember(animationScope) {
            DampedDragAnimation(
                animationScope = animationScope,
                initialValue = selectedTabIndex().toFloat(),
                valueRange = 0f..(tabsCount - 1).toFloat(),
                visibilityThreshold = 0.001f,
                initialScale = 1f,
                pressedScale = 78f / 56f,
                // 【对原版的增强：任意 tab 按住都能拖拽】
                // 原版 KSU 的拖拽手势只挂在层3 pill 上，而 pill 静止时仅覆盖「当前选中的那个 tab」
                // → 按住其它 tab 左右拖完全没反应（只有按在选中 tab 上才能拖）。
                // 现在手势区已扩到整条 dock（见文件末尾的手势层），
                // 于是在按下瞬间先记下「手指下的那个 tab」作为拖拽起点，之后的横向位移都基于它，
                // 任意 tab 按住都能直接左右拖。
                onDragStarted = { position ->
                    // 底栏接管：视觉改读内部 drag 值；取消未完成的交接
                    barDragging = true
                    handoffToPager = false
                    dragState[0] = with(density) {
                        (position.x - 4f.dp.toPx()) / tabWidth
                    }.toInt().fastCoerceIn(0, tabsCount - 1).toFloat()
                    dragState[1] = 0f
                },
                onDragStopped = {
                    val targetIndex = targetValue.fastRoundToInt().fastCoerceIn(0, tabsCount - 1)
                    // ★★★ b237 修复「点/双击当前 tab 无反应」：
                    //   snapshotFlow { currentIndex } 只在值**变化**时发射 ⇒ 点当前 tab 时
                    //   currentIndex 不变 ⇒ onTabSelected 永不回调 ⇒ 宿主的 tapTab 永不派发
                    //   ⇒ 陌陌「点当前 tab = 刷新 feed」整条失效（外层手势层又挡住了
                    //   下层 LiquidBottomTab 的 clickable，也没有兜底）。
                    //   ⇒ 对「没怎么拖动（<8dp）且落回原格」的情况手动补发一次回调；
                    //   拖动后落回原格**不补**（b152 教训：拖回起手格不许当轻点，否则误刷新）。
                    //   变化的情况仍由 snapshotFlow 派发，不会双发。
                    val tapNoMove = abs(dragState[1]) < with(density) { 8f.dp.toPx() }
                    val indexUnchanged = targetIndex == currentIndex
                    currentIndex = targetIndex
                    animateToValue(targetIndex.toFloat())
                    if (indexUnchanged && tapNoMove) {
                        onTabSelected(targetIndex)
                    }
                    // 松手：底栏不再独占视觉；等 pager 追上目标格再交回外部进度。
                    // 若外部没接 pagerProgress（null 模式），直接交回内部值即可。
                    barDragging = false
                    handoffToPager = pagerProgressLatest != null
                    animationScope.launch {
                        offsetAnimation.animateTo(
                            0f,
                            spring(1f, 300f, 0.5f)
                        )
                    }
                },
                onDrag = { _, dragAmount ->
                    val ltr = if (isLtr) 1f else -1f
                    dragState[1] += dragAmount.x
                    val next = (dragState[0] + dragState[1] / tabWidth * ltr)
                        .fastCoerceIn(0f, (tabsCount - 1).toFloat())
                    // 把被边界 clamp 掉的位移一起吃回去，否则拖到两端后回拖会有一段「空行程」
                    dragState[1] = (next - dragState[0]) / ltr * tabWidth
                    updateValue(next)
                    animationScope.launch {
                        offsetAnimation.snapTo(offsetAnimation.value + dragAmount.x)
                    }
                }
            )
        }
        LaunchedEffect(selectedTabIndex) {
            snapshotFlow { selectedTabIndex() }
                .collectLatest { index ->
                    currentIndex = index
                }
        }
        LaunchedEffect(dampedDragAnimation) {
            snapshotFlow { currentIndex }
                .drop(1)
                .collectLatest { index ->
                    dampedDragAnimation.animateToValue(index.toFloat())
                    onTabSelected(index)
                }
        }

        /*
         * ★【手势源仲裁】pill 视觉位置：
         *  - 底栏拖拽中 / 松手后 pager 尚未追上 → 内部 drag 值（跟手指、交接不回跳）
         *  - 静止且 pager 已就位 → 外部 pager 进度（横滑时逐帧跟手）
         * 用 derivedStateOf 包一层：外部进度每帧变化只重绘 pill，不整棵重组（折射面重采样会闪）。
         */
        val visualIndex by remember(pagerProgress) {
            derivedStateOf {
                if (barDragging || handoffToPager) {
                    dampedDragAnimation.value
                } else {
                    pagerProgress?.invoke()?.fastCoerceIn(0f, (tabsCount - 1).toFloat())
                        ?: dampedDragAnimation.value
                }
            }
        }

        /*
         * 交接监控：底栏松手后，AppScaffold 会 animateToPage 把 pager 滑到目标格。
         * 每帧比对 pager 进度与目标 index，误差 < 0.05 格视为追上，解除 handoff，
         * 视觉源切回外部 pager 进度。之后内容横滑就能正常逐帧驱动 pill。
         */
        val progressProvider = pagerProgress
        if (progressProvider != null) {
            LaunchedEffect(handoffToPager) {
                if (!handoffToPager) return@LaunchedEffect
                /*
                 * 兜底超时：pager 动画若被中途横滑打断，进度可能永远追不上 currentIndex，
                 * 届时若不解除 handoff，pill 会永久读内部值 → 横滑联动彻底失效。
                 * 正常动画几百毫秒内就 first 命中，超时分支只是防死锁，不影响观感。
                 */
                withTimeoutOrNull(1200L) {
                    snapshotFlow { progressProvider() }
                        .first { progress -> abs(progress - currentIndex.toFloat()) < 0.05f }
                }
                handoffToPager = false
            }
        }

        val interactiveHighlight = remember(animationScope) {
            InteractiveHighlight(
                animationScope = animationScope,
                position = { size, offset ->
                    Offset(
                        if (isLtr) (visualIndex + 0.5f) * tabWidth + panelOffset
                        else size.width - (visualIndex + 0.5f) * tabWidth + panelOffset,
                        size.height / 2f
                    )
                }
            )
        }

        Row(
            Modifier
                .graphicsLayer {
                    translationX = panelOffset
                }
                .drawBackdrop(
                    backdrop = backdrop,
                    // 原版用 com.kyant.shapes.Capsule()（项目未引入该包）；
                    // RoundedCornerShape(percent = 50) 与 Capsule 严格等价（50% 相对圆角）。
                    // ⚠️ 必须用 **percent**（相对实际高度），不要改成绝对半径 dp：
                    //    本库三层高度并不相同（层1 dock 64dp，层2/pill 56dp），
                    //    绝对半径没法同时贴合三层 —— 圆角调小时 pill 会在 dock 内露出方框。
                    shape = { RoundedCornerShape(percent = cornerRadius.value.fastRoundToInt().fastCoerceIn(0, 50)) },
                    effects = {
                        // 【KSU 原版 1:1】vibrancy() = colorControls(saturation = 1.5f)；blur 8dp；lens(24, 24)
                        // 这三个改为读形参（默认值 1.5 / 8 / 24 与原版一致），让设置页的
                        // 饱和度 / 模糊 / 折射带高度 / 放大强度 滑杆真正生效；
                        // 此前是硬编码，形参声明了却没接线 → 那几个滑杆拖动无任何反应。
                        // 注：vibrancy() 是**无参**函数（内部固定 1.5f），要可调必须用
                        //     colorControls(saturation = ...) —— saturation=1.5f 时与 vibrancy() 完全等价。
                        colorControls(saturation = saturation)
                        blur(blurRadius.toPx())
                        lens(refractionHeight.toPx(), refractionAmount.toPx())
                    },
                    layerBlock = {
                        // 层1(可见 dock) 的按压整体缩放（KSU 原版 1:1）。
                        // ⚠️ 历史教训：v1.40~v1.59 曾误以为「层1 与层2 的 content 必须严格同变换」，
                        //    于是给层2 也补了一段一模一样的 layerBlock → 层2 被**双重缩放**
                        //    （1.2x content + layerBlock 再缩放）→ 磨砂层分层 / 蓝白字错位，绕了四轮。
                        //    v1.60 把自创改动全部撤掉后一次就对了 → **层2 绝对不要加 layerBlock**。
                        //    详见本文件头部的三层说明。
                        // 这里只用固定 dp、不引用任何 GlassParams，所以用户调参数不会破坏对齐。
                        val progress = dampedDragAnimation.pressProgress
                        val scale = lerp(1f, 1f + 16f.dp.toPx() / size.width, progress)
                        scaleX = scale
                        scaleY = scale
                    },
                    onDrawSurface = {
                        // 【MomoClean b210】dock 静止更透（containerAlpha 已调低），
                        // 按下时**微微变浓**。层3(pill) 静止画的正是 Black/White @0.1，
                        // 所以这里随 pressProgress 线性叠同一层 0.1 ⇒ 按到底时 dock 浓度
                        // 恰好等于 pill 静止浓度（浅色主题 = 灰 10%，深色 = 白 10%）。
                        drawRect(containerColor)
                        val pressP = dampedDragAnimation.pressProgress
                        if (pressP > 0f) {
                            drawRect(
                                if (isLightTheme) Color.Black.copy(0.1f)
                                else Color.White.copy(0.1f),
                                alpha = pressP
                            )
                        }
                    }
                )
                .then(interactiveHighlight.modifier)
                .height(64f.dp)
                .fillMaxWidth()
                .padding(4f.dp),
            verticalAlignment = Alignment.CenterVertically,
            content = content
        )

        CompositionLocalProvider(
            LocalLiquidBottomTabScale provides {
                lerp(1f, 1.2f, dampedDragAnimation.pressProgress)
            }
        ) {
            Row(
                Modifier
                    .clearAndSetSemantics {}
                    .alpha(0f)
                    .layerBackdrop(tabsBackdrop)
                    .graphicsLayer {
                        translationX = panelOffset
                    }
                    .drawBackdrop(
                        backdrop = backdrop,
                        // 层2（染蓝层）高 56dp、相对 dock 内缩 4dp → 与 pill 用同一套同心圆角。
                        shape = { RoundedCornerShape(percent = cornerRadius.value.fastRoundToInt().fastCoerceIn(0, 50)) },
                        effects = {
                            val progress = dampedDragAnimation.pressProgress
                            // 【KSU 原版 1:1】vibrancy() + blur(8dp) + lens(24,24)*progress
                            // 同样改为读形参（默认值即原版），使设置页滑杆对层2 也生效。
                            colorControls(saturation = saturation)
                            blur(blurRadius.toPx())
                            lens(
                                refractionHeight.toPx() * progress,
                                refractionAmount.toPx() * progress
                            )
                        },
                        highlight = {
                            val progress = dampedDragAnimation.pressProgress
                            Highlight.Default.copy(alpha = progress)
                        },
                        onDrawSurface = { drawRect(containerColor) }
                    )
                    .then(interactiveHighlight.modifier)
                    .height(56f.dp)
                    .fillMaxWidth()
                    .padding(horizontal = 4f.dp)
                    .graphicsLayer(colorFilter = ColorFilter.tint(accentColor)),
                verticalAlignment = Alignment.CenterVertically,
                content = content
            )
        }

        Box(
            Modifier
                .padding(horizontal = 4f.dp)
                .graphicsLayer {
                    translationX =
                        if (isLtr) visualIndex * tabWidth + panelOffset
                        else size.width - (visualIndex + 1f) * tabWidth + panelOffset
                }
                // 【注意】原版的手势探测（interactiveHighlight.gestureModifier +
                // dampedDragAnimation.modifier）挂在本 pill 上 —— pill 静止时只覆盖当前选中的 tab，
                // 这就是「只有按住选中 tab 才能拖拽」的来源。现已整体上移到本文件末尾那条
                // 「手势层」（覆盖整条 dock），这里**不要再挂回来**，否则两个手势节点会同时响应、
                // value 被更新两次。
                .drawBackdrop(
                    // ★ b236：b235 的诊断开关（qg_comb1）已移除 —— 它在 `if` 里调 remember
                    //   （Compose 规范禁止：slot table 会错位）且每次重组都走反射。回归原版合成。
                    backdrop = rememberCombinedBackdrop(backdrop, tabsBackdrop),
                    // 层3（选中 pill）与层2 共用同一套同心圆角 → 三层边缘在任意圆角值下都贴合。
                    shape = { RoundedCornerShape(percent = cornerRadius.value.fastRoundToInt().fastCoerceIn(0, 50)) },
                    effects = {
                        val progress = dampedDragAnimation.pressProgress
                        // 【KSU 原版 1:1】层3(pill) 折射放大：默认 lens(10,14)*progress + 色散。
                        // 之前写死 10/14 与 chromaticAberration=true，且 chromaticAberration/depthEffect 形参未接入；
                        // 现接到形参（默认 10/14/true/false = 原版），让设置页的色散/景深开关与"按压透镜尺寸"生效。
                        lens(
                            pressLensHeight.toPx() * progress,
                            pressLensAmount.toPx() * progress,
                            depthEffect = depthEffect,
                            chromaticAberration = chromaticAberration
                        )
                    },
                    highlight = {
                        val progress = dampedDragAnimation.pressProgress
                        Highlight.Default.copy(alpha = progress)
                    },
                    shadow = {
                        val progress = dampedDragAnimation.pressProgress
                        Shadow(alpha = progress)
                    },
                    innerShadow = {
                        val progress = dampedDragAnimation.pressProgress
                        InnerShadow(
                            radius = 8f.dp * progress,
                            alpha = progress
                        )
                    },
                    layerBlock = {
                        // ★ b243：删除 KSU 原版的两行速度形变 ——
                        //   `scaleX /= 1 - v*0.75` / `scaleY *= 1 - v*0.25`。
                        //   用户实测（2026-10-01）：轻扫后 pill 变「左右椭圆」（v>0 横向拉长+
                        //   纵向压扁）或「上下椭圆」（v<0 反向），且速度弹簧(0.5/300)衰减慢
                        //   ⇒ 椭圆停留近 1 秒，观感是 bug 而非液感。
                        //   保留 press() 的 uniform pressedScale(78/56)——那是液滴物理，不动。
                        scaleX = dampedDragAnimation.scaleX
                        scaleY = dampedDragAnimation.scaleY
                    },
                    onDrawSurface = {
                        val progress = dampedDragAnimation.pressProgress
                        drawRect(
                            if (isLightTheme) Color.Black.copy(0.1f)
                            else Color.White.copy(0.1f),
                            alpha = 1f - progress
                        )
                        drawRect(Color.Black.copy(alpha = 0.03f * progress))
                    }
                )
                .height(56f.dp)
                .fillMaxWidth(1f / tabsCount)
        )

        // ===== 【对原版的增强】覆盖整条 dock 的手势层 =====
        // 目的：让**任意 tab 按住都能左右拖拽**，而不是只有当前选中的那个 tab。
        //
        // 原版把按压/拖拽手势挂在层3 的 pill 上，而 pill 静止时只有 1/tabsCount 宽、且只落在
        // 「当前选中 tab」的位置 → 按住其它 tab 时手指根本没落在手势区里，拖动毫无反应。
        //
        // 为什么新开一层、而不是直接挂到层1：层1/层2/层3 是同一个 Box 里的**兄弟节点**，
        // 层2（不可见染蓝层）与层3（pill）的 z 序都在层1 之上，而 Compose 的命中测试只会把
        // 指针事件交给「最上面命中的那棵子树」→ 手势挂层1 会收不到事件。
        // 本层声明在最末 → z 序最高，稳定拿到整条 dock 的触摸。
        //
        // 点击语义靠什么保证：下层的 clickable 被本层挡住后不再收到事件，但
        //   ① 按下瞬间 onDragStarted 已把 pill 定位到手指所在 tab；
        //   ② 松手时 onDragStopped 按落点更新 currentIndex → 回调 onTabSelected；
        // 所以「点一下换 tab」与原版等效（唯一差别：pill 是按下就开始滑，而不是抬起后）。
        // 下层 content 的 clickable 保持原样不动 —— 若某些 Compose 版本会把事件分发给多个
        // 重叠兄弟，也只是同值重复回调，幂等无副作用。
        //
        // 尺寸/位置与层1 严格一致（满宽 × 64dp、左对齐）：onDragStarted 里
        // `index = (position.x - 4dp) / tabWidth` 的反算依赖这个坐标基准。
        //
        // Modifier 顺序：Main pass 由内向外派发 → dampedDragAnimation 放内层先跑（真正拖拽时它会
        // consume 事件，从而取消下层 clickable 的「这次算点击」），highlight 放外层（它不检查
        // isConsumed），两者不会互相打断。
        Box(
            Modifier
                .fillMaxWidth()
                .height(64f.dp)
                .then(interactiveHighlight.gestureModifier)
                // ★ 手势层恢复：单击/拖拽必须挂，否则底栏完全收不到事件。
                //   它只覆盖底栏 64dp 区域，内容区横滑在 pager 上，两者不再互斥——
                //   底栏拖拽时通过 barDragging 让 pill 读内部值，pager 不会来抢视觉。
                .then(dampedDragAnimation.modifier)
        )
    }
}
