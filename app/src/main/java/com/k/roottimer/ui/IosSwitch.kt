package com.k.roottimer.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.viewinterop.AndroidView
import com.workbuddy.s24dialogkiller.IosSwitch as IosSwitchView

/**
 * iOS 风格自绘开关（[IosSwitchView]）的 Compose 包装。
 *
 * 用 AndroidView 包住原生 CompoundButton，保持与 Material3 Switch 一致的
 * 最小调用签名 (checked / onCheckedChange)，所以关于页两处可以直接替换。
 * 轨道尺寸由 View 自己的 onMeasure 固定（50×30dp），外层不要再加 size。
 * onCheckedChange 必传 —— 没有"只读开关"这个分支，需要不可点请传 enabled=false。
 */
@Composable
fun IosSwitch(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    // 回调会随重组变化，用 rememberUpdatedState 保证 AndroidView 里拿到的是最新的
    val callback by rememberUpdatedState(onCheckedChange)
    AndroidView(
        modifier = modifier,
        factory = { ctx ->
            IosSwitchView(ctx).apply {
                // 首次落位：View 尚未 laid out，内部会直接定位不跑动画
                isChecked = checked
            }
        },
        update = { view ->
            view.isEnabled = enabled
            /*
             * 先摘监听再同步 checked。
             * CompoundButton.setChecked 会回调 OnCheckedChangeListener，
             * 不摘的话"外部状态变化导致的程序性设值"会被当成用户点了一下，
             * 回调再写一次设置，甚至可能来回抖动。
             */
            view.setOnCheckedChangeListener(null)
            if (view.isChecked != checked) view.isChecked = checked
            view.setOnCheckedChangeListener { _, isChecked -> callback(isChecked) }
        }
    )
}
