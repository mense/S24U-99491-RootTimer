package com.k.roottimer.ui

import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.SaveAlt
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.k.roottimer.exploit.Engine
import com.k.roottimer.exploit.RunOutcome
import com.k.roottimer.exploit.RunRecord
import com.k.roottimer.exploit.RunStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val Accent = Color(0xFF0A84FF)
private val Ok = Color(0xFF30D158)
private val Err = Color(0xFFFF453A)
private val Warn = Color(0xFFFF9F0A)

/**
 * 日志页（Lab 2）。
 *
 * 按运行次数倒序列出，每次运行 = 一条（折叠态显示：时间 / 结果 / 耗时）。
 * 点开展开详情 —— 完整日志正文 + 单条导出。
 * 顶栏可导出全部到 Download/RootTimer99491/。
 */
@Composable
fun LogScreen(isLight: Boolean) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val version by Engine.runsVersion.collectAsState()

    var runs by remember { mutableStateOf<List<RunRecord>>(emptyList()) }
    var expanded by remember { mutableStateOf<String?>(null) }

    // 版本变化（每次运行结束）就重载
    LaunchedEffect(version) {
        runs = withContext(Dispatchers.IO) { RunStore.list(ctx, Engine.activeRunId()) }
    }

    val ink = if (isLight) Color(0xFF1C1C1E) else Color(0xFFF2F2F7)
    val sub = ink.copy(alpha = 0.5f)
    val card = if (isLight) Color.White.copy(alpha = 0.72f)
    else Color.White.copy(alpha = 0.06f)
    val panel = if (isLight) Color(0xFF1A1A1E) else Color(0xFF0A0A0C)

    Column(
        Modifier
            .fillMaxSize()
            .padding(horizontal = 20.dp)
            .padding(top = 52.dp, bottom = 112.dp)
    ) {
        // ── 顶栏 ──
        Row(
            Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text("运行记录", color = ink, fontSize = 28.sp, fontWeight = FontWeight.Bold)
                Text(
                    "${runs.size} 次运行",
                    color = sub, fontSize = 12.sp,
                    modifier = Modifier.padding(top = 2.dp)
                )
            }
            Row {
                IconChip(Icons.Rounded.SaveAlt, card, ink) {
                    scope.launch {
                        val p = withContext(Dispatchers.IO) { RunStore.exportAll(ctx) }
                        Toast.makeText(
                            ctx,
                            if (p != null) "已导出到 $p" else "没有可导出的记录",
                            Toast.LENGTH_LONG
                        ).show()
                    }
                }
                Spacer(Modifier.width(8.dp))
                IconChip(Icons.Rounded.Delete, card, ink) {
                    scope.launch {
                        withContext(Dispatchers.IO) { RunStore.clear(ctx) }
                        runs = emptyList()
                        expanded = null
                        Toast.makeText(ctx, "已清空记录", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }

        Spacer(Modifier.height(14.dp))

        if (runs.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text("暂无运行记录", color = sub, fontSize = 14.sp)
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "回到主页开始一次提权",
                        color = sub.copy(alpha = 0.6f), fontSize = 12.sp
                    )
                }
            }
        } else {
            LazyColumn(
                Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                items(runs, key = { it.id }) { rec ->
                    RunCard(
                        rec = rec,
                        expanded = expanded == rec.id,
                        card = card,
                        panel = panel,
                        ink = ink,
                        sub = sub,
                        onToggle = {
                            expanded = if (expanded == rec.id) null else rec.id
                        },
                        onExport = {
                            scope.launch {
                                val p = withContext(Dispatchers.IO) {
                                    RunStore.exportToDownload(ctx, rec)
                                }
                                Toast.makeText(
                                    ctx,
                                    if (p != null) "已导出到 $p" else "导出失败",
                                    Toast.LENGTH_LONG
                                ).show()
                            }
                        },
                        onCopy = {
                            scope.launch {
                                val cm = ctx.getSystemService(
                                    android.content.Context.CLIPBOARD_SERVICE
                                ) as android.content.ClipboardManager
                                cm.setPrimaryClip(
                                    android.content.ClipData.newPlainText(
                                        "rt-run", RunStore.toText(rec)
                                    )
                                )
                                Toast.makeText(ctx, "已复制", Toast.LENGTH_SHORT).show()
                            }
                        },
                        onDelete = {
                            scope.launch {
                                withContext(Dispatchers.IO) { RunStore.delete(ctx, rec.id) }
                                runs = runs.filterNot { it.id == rec.id }
                                if (expanded == rec.id) expanded = null
                            }
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun RunCard(
    rec: RunRecord,
    expanded: Boolean,
    card: Color,
    panel: Color,
    ink: Color,
    sub: Color,
    onToggle: () -> Unit,
    onExport: () -> Unit,
    onCopy: () -> Unit,
    onDelete: () -> Unit,
) {
    val accent = when (rec.outcome) {
        RunOutcome.SUCCESS -> Ok
        RunOutcome.FAILED -> Err
        RunOutcome.RUNNING -> Accent
        RunOutcome.ABORTED -> Warn
    }

    Column(
        Modifier
            .fillMaxWidth()
            .background(card, RoundedCornerShape(16.dp))
    ) {
        // ── 折叠态：一行三列 ──
        Row(
            Modifier
                .fillMaxWidth()
                .clickable(onClick = onToggle)
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(Modifier.size(8.dp).background(accent, CircleShape))
            Spacer(Modifier.width(10.dp))

            Column(Modifier.weight(1f)) {
                Text(
                    rec.startText(),
                    color = ink, fontSize = 14.sp, fontWeight = FontWeight.Medium
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    buildString {
                        append(rec.outcome.label)
                        append(" · ")
                        append(rec.durationText())
                        if (rec.attempts > 0) append(" · ${rec.attempts} 次")
                        if (rec.note.isNotEmpty()) {
                            append(" · ")
                            append(rec.note)
                        }
                    },
                    color = if (rec.outcome == RunOutcome.SUCCESS) Ok.copy(alpha = 0.85f)
                    else sub,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            Icon(
                if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                null, tint = sub, modifier = Modifier.size(20.dp)
            )
        }

        // ── 展开：元信息 + 详情日志 ──
        AnimatedVisibility(visible = expanded) {
            Column(Modifier.padding(horizontal = 14.dp).padding(bottom = 14.dp)) {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    SmallChip("导出", Icons.Rounded.SaveAlt, ink, onExport)
                    SmallChip("复制", Icons.Rounded.ContentCopy, ink, onCopy)
                    SmallChip("删除", Icons.Rounded.Delete, Err, onDelete)
                }

                Spacer(Modifier.height(10.dp))

                Text(
                    "${rec.device} · ${rec.kernel} · ${rec.build}",
                    color = sub, fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace
                )

                Spacer(Modifier.height(8.dp))

                Box(
                    Modifier
                        .fillMaxWidth()
                        .background(panel, RoundedCornerShape(12.dp))
                        .heightIn(min = 120.dp, max = 460.dp)
                ) {
                    if (rec.lines.isEmpty()) {
                        Text(
                            "（无日志）",
                            color = Color.White.copy(alpha = 0.3f),
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.padding(12.dp)
                        )
                    } else {
                        // 长行自动折行，只保留垂直滚动：横向滑动留给三页切换手势
                        LazyColumn(Modifier.padding(10.dp)) {
                            items(rec.lines) { line ->
                                Text(
                                    line,
                                    color = lineColor(line),
                                    fontSize = 10.sp,
                                    lineHeight = 15.sp,
                                    fontFamily = FontFamily.Monospace,
                                    modifier = Modifier.padding(vertical = 0.5.dp)
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SmallChip(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    tint: Color,
    onClick: () -> Unit,
) {
    Row(
        Modifier
            .background(tint.copy(alpha = 0.12f), RoundedCornerShape(9.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(icon, null, tint = tint, modifier = Modifier.size(13.dp))
        Spacer(Modifier.width(4.dp))
        Text(label, color = tint, fontSize = 11.sp)
    }
}

@Composable
private fun IconChip(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    bg: Color,
    tint: Color,
    onClick: () -> Unit
) {
    Box(
        Modifier
            .size(36.dp)
            .background(bg, CircleShape)
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Icon(icon, null, tint = tint, modifier = Modifier.size(17.dp))
    }
}

private fun lineColor(line: String): Color {
    val s = line.lowercase()
    return when {
        s.contains("ksu_loaded") || s.contains("hit=1") ||
            s.contains("uid=0") || s.contains("✅") ||
            s.contains("✓") -> Color(0xFF4ADE80)
        s.contains("fastfail") || s.contains("parking") ||
            s.contains("failed") || s.contains("✗") ->
            Color(0xFFFF6B6B)
        s.contains("burst") || s.contains("plant") || s.contains("umh") ->
            Color(0xFF6CB6FF)
        s.contains("冷却") || s.contains("负载") || s.contains("等待") ->
            Color(0xFFFFC66D)
        line.startsWith("──") || line.startsWith("══") ->
            Color.White.copy(alpha = 0.4f)
        else -> Color.White.copy(alpha = 0.78f)
    }
}
