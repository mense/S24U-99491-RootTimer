package com.kyant.backdrop.catalog.utils

import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.input.pointer.AwaitPointerEventScope
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.PointerId
import androidx.compose.ui.input.pointer.PointerInputChange
import androidx.compose.ui.input.pointer.PointerInputScope
import androidx.compose.ui.input.pointer.changedToUpIgnoreConsumed
import androidx.compose.ui.input.pointer.positionChange
import androidx.compose.ui.util.fastFirstOrNull

suspend fun PointerInputScope.inspectDragGestures(
    onDragStart: (down: PointerInputChange) -> Unit = {},
    onDragEnd: (change: PointerInputChange) -> Unit = {},
    onDragCancel: () -> Unit = {},
    onDrag: (change: PointerInputChange, dragAmount: Offset) -> Unit
) {
    // 位移超过 touchSlop 才算「真的在拖」，此时才会消费事件（见 drag()）。
    // 没有这道门限的话：手势区一旦从 pill 扩到整条 dock，就会和 tab 自己的 clickable 抢事件——
    // 轻点时手指的 1~2px 抖动也会把 up 消费掉，导致点击完全失效。
    val touchSlop = viewConfiguration.touchSlop
    awaitEachGesture {
        val initialDown = awaitFirstDown(false, PointerEventPass.Initial)

        val down = awaitFirstDown(false)
        val drag = initialDown

        onDragStart(down)
        onDrag(drag, Offset.Zero)
        val upEvent =
            drag(
                pointerId = drag.id,
                touchSlop = touchSlop,
                onDrag = { change, dragging ->
                    onDrag(change, change.positionChange())
                    if (dragging) change.consume()
                }
            )
        if (upEvent == null) {
            onDragCancel()
        } else {
            onDragEnd(upEvent)
        }
    }
}

/**
 * @param touchSlop 门限：累计位移超过它才标记 [onDrag] 的 `dragging = true`；
 *   只有 `dragging` 时才会消费事件，从而取消下层 clickable 的这次「点击」。
 * @param onDrag 第二个参数 = 是否已进入真正的拖拽（超过 touchSlop）。
 */
private suspend inline fun AwaitPointerEventScope.drag(
    pointerId: PointerId,
    touchSlop: Float,
    onDrag: (change: PointerInputChange, dragging: Boolean) -> Unit
): PointerInputChange? {
    val isPointerUp = currentEvent.changes.fastFirstOrNull { it.id == pointerId }?.pressed != true
    if (isPointerUp) {
        return null
    }
    var pointer = pointerId
    var draggedDistance = 0f
    var dragging = false
    while (true) {
        val change = awaitDragOrUp(pointer) ?: return null
        if (change.isConsumed) {
            return null
        }
        if (change.changedToUpIgnoreConsumed()) {
            // 拖拽结束时也要消费 up：否则「拖到 C 松手」之后，层1 的 clickable 还会把这次触摸
            // 当成一次点击、再触发按下处那个 tab 的 onClick，把刚拖到的索引拽回去。
            if (dragging) change.consume()
            return change
        }
        if (!dragging) {
            draggedDistance += change.positionChange().getDistance()
            dragging = draggedDistance > touchSlop
        }
        onDrag(change, dragging)
        pointer = change.id
    }
}

private suspend inline fun AwaitPointerEventScope.awaitDragOrUp(
    pointerId: PointerId
): PointerInputChange? {
    var pointer = pointerId
    while (true) {
        val event = awaitPointerEvent()
        val dragEvent = event.changes.fastFirstOrNull { it.id == pointer } ?: return null
        if (dragEvent.changedToUpIgnoreConsumed()) {
            val otherDown = event.changes.fastFirstOrNull { it.pressed }
            if (otherDown == null) {
                return dragEvent
            } else {
                pointer = otherDown.id
            }
        } else {
            val hasDragged = dragEvent.previousPosition != dragEvent.position
            if (hasDragged) {
                return dragEvent
            }
        }
    }
}
