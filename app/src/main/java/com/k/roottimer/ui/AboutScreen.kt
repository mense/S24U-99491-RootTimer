package com.k.roottimer.ui

import com.k.roottimer.exploit.DeviceInfo
import com.k.roottimer.exploit.Prefs
import androidx.compose.runtime.setValue
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateOf
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val Accent = Color(0xFF0A84FF)

private data class Credit(
    val name: String,
    val desc: String,
    val url: String,
)

private val CREDITS = listOf(
    Credit(
        "woshigenm / CVE-2026-99491",
        "漏洞原始 PoC（GPL-2.0，Wacom uhid UAF）",
        "https://github.com/woshigenm/CVE-2026-99491"
    ),
    Credit(
        "gsmchen / S25 POC",
        "三星 S25 同固件家族一手 POC，cap-only cred 路线参考",
        "https://github.com/CrackerCat/CVE-2026-99491"
    ),
    Credit(
        "diabl0w / KernelSU",
        "三星 KDP 兼容内核模块（samsung-v2.2 / 32687），主线三星适配参考",
        "https://github.com/diabl0w/KernelSU"
    ),
    Credit(
        "tiann / KernelSU",
        "KernelSU 主线 v3.3.2，本版已移植三星 KDP/RKP/DEFEX 适配并内置 ko/ksud",
        "https://github.com/tiann/KernelSU"
    ),
    Credit(
        "RikkaApps / Shizuku",
        "以 shell 身份执行代码的授权通道",
        "https://github.com/RikkaApps/Shizuku"
    ),
    Credit(
        "Kyant0 / AndroidLiquidGlass",
        "液态玻璃悬浮底栏（MIT），界面观感来源",
        "https://github.com/Kyant0/AndroidLiquidGlass"
    ),
)

/** 关于页（Lab 3）。 */
@Composable
fun AboutScreen(
    isLight: Boolean,
    barAutoHide: Boolean,
    onBarAutoHideChange: (Boolean) -> Unit,
) {
    val ctx = LocalContext.current
    val versionName = remember {
        runCatching {
            ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName
        }.getOrDefault("?")
    }
    val ink = if (isLight) Color(0xFF1C1C1E) else Color(0xFFF2F2F7)
    val sub = ink.copy(alpha = 0.55f)
    val card = if (isLight) Color.White.copy(alpha = 0.72f) else Color.White.copy(alpha = 0.06f)

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp)
            .padding(top = 56.dp, bottom = 120.dp)
    ) {
        Text("关于", color = ink, fontSize = 34.sp, fontWeight = FontWeight.Bold)
        Text(
            "S24U 99491 Root · v$versionName",
            color = sub, fontSize = 14.sp,
            modifier = Modifier.padding(top = 4.dp)
        )
        Spacer(Modifier.height(28.dp))

        SectionCard("项目说明", card, ink, sub) {
            Text(
                "基于 CVE-2026-99491（Wacom uhid 释放后重用）的" +
                    "Android 本地提权工具，为 Samsung SM-S9280（e3q）多版本内核适配" +
                    "（${DeviceInfo.SUPPORTED_KERNELS.joinToString(" / ")} · ${DeviceInfo.SUPPORTED_BUILD_HINT}），" +
                    "按系统构建自动加载对应 profile。\n\n" +
                    "利用链：uhid UAF → 受约束 8 字节写 → cap-only cred（仅写 capabilities，不改 uid，规避三星 KDP）" +
                    "→ KernelSU v3.3.2 三星适配 ko/ksud late-load → 临时 root。\n\n" +
                    "源码已开源（App 壳 / payload / 内核适配 / 经验文档，不含二进制载荷）：",
                color = ink.copy(alpha = 0.85f),
                fontSize = 13.sp,
                lineHeight = 21.sp
            )
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.clickable {
                    runCatching {
                        ctx.startActivity(
                            Intent(
                                Intent.ACTION_VIEW,
                                Uri.parse("https://github.com/mense/S24U-99491-RootTimer")
                            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        )
                    }
                },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    Icons.AutoMirrored.Rounded.OpenInNew, null,
                    tint = Accent, modifier = Modifier.size(14.dp)
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    "github.com/mense/S24U-99491-RootTimer",
                    color = Accent, fontSize = 12.5.sp
                )
            }
        }

        Spacer(Modifier.height(14.dp))

        SectionCard("运行环境", card, ink, sub) {
            Kv("目标设备", "SM-S9280 (e3q)", ink, sub)
            Kv("目标内核", DeviceInfo.SUPPORTED_KERNELS.joinToString(" / ") + "-android14-11", ink, sub)
            Kv("已核验构建", DeviceInfo.SUPPORTED_BUILD_HINT, ink, sub)
            Kv("需要", "Shizuku（shell 权限）", ink, sub)
            Kv("管理器", "KernelSU v3.3.2 Samsung（内置 ko/ksud）", ink, sub)
            Kv("权限", "运行时临时 root（重启失效）", ink, sub)
        }

        Spacer(Modifier.height(14.dp))

        /*
         * 执行选项：熄屏开关。
         *
         * 放在关于页而不是主页 —— 它不是每次都要动的选择，
         * 放主页会挤掉按钮和日志窗的空间。
         *
         * 熄屏的原因：屏幕亮着时 SurfaceFlinger / 渲染线程反复申请释放内存，
         * 把 OOM 回收时机搅乱，抢页窗口变窄。但有时需要盯着屏幕，所以可关。
         */
        SectionCard("执行选项", card, ink, sub) {
            var screenOff by remember { mutableStateOf(Prefs.screenOff(ctx)) }
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text("运行时熄屏", color = ink, fontSize = 13.5.sp)
                    Text(
                        if (screenOff) "命中率更高，但看不到进度" else "保持亮屏，可以盯着日志",
                        color = sub, fontSize = 11.sp,
                        modifier = Modifier.padding(top = 2.dp)
                    )
                }
                IosSwitch(
                    checked = screenOff,
                    onCheckedChange = {
                        screenOff = it
                        Prefs.setScreenOff(ctx, it)
                    }
                )
            }

            Spacer(Modifier.height(14.dp))

            /*
             * 底栏隐藏：给日志窗多让出一块地方。
             * 状态由 MainActivity 持有 —— 开关切完立刻作用到底栏，
             * 不用先切到别的页再回来才生效。
             */
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text("底栏可下滑隐藏", color = ink, fontSize = 13.5.sp)
                    Text(
                        if (barAutoHide) "浏览时收起，回滑呼出"
                        else "底栏常驻，不随滚动隐藏",
                        color = sub, fontSize = 11.sp,
                        modifier = Modifier.padding(top = 2.dp)
                    )
                }
                IosSwitch(
                    checked = barAutoHide,
                    onCheckedChange = onBarAutoHideChange
                )
            }
        }

        Spacer(Modifier.height(14.dp))

        SectionCard("风险提示", card, ink, sub) {
            Text(
                "· 提权依赖内核竞态与页回收，可能失败；失败时停手，本工具绝不自动重启\n" +
                    "· 每个开机周期仅允许一次开火（PARKED 保护）；本周期内如需重试请自行手动重启设备\n" +
                    "· 运行期间不要操作设备，避免干扰页回收窗口\n" +
                    "· 这是临时 root：KernelSU 模块与 su 在重启后失效\n" +
                    "· 仅在你自己拥有或明确授权的设备上使用",
                color = ink.copy(alpha = 0.85f),
                fontSize = 13.sp,
                lineHeight = 21.sp
            )
        }

        Spacer(Modifier.height(28.dp))

        Text(
            "参考项目",
            color = ink, fontSize = 17.sp, fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(bottom = 10.dp)
        )

        CREDITS.forEach { credit ->
            CreditRow(credit, card, ink, sub) {
                runCatching {
                    ctx.startActivity(
                        Intent(Intent.ACTION_VIEW, Uri.parse(credit.url))
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
        }

        Spacer(Modifier.height(20.dp))
        Text(
            "本工具仅用于安全研究与自有设备维护。",
            color = sub.copy(alpha = 0.7f),
            fontSize = 11.sp
        )
    }
}

@Composable
private fun SectionCard(
    title: String,
    card: Color,
    ink: Color,
    sub: Color,
    content: @Composable () -> Unit
) {
    Column(
        Modifier
            .fillMaxWidth()
            .background(card, RoundedCornerShape(20.dp))
            .padding(18.dp)
    ) {
        Text(title, color = ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(10.dp))
        content()
    }
}

@Composable
private fun Kv(label: String, value: String, ink: Color, sub: Color) {
    Row(
        Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(label, color = sub, fontSize = 13.sp)
        Text(value, color = ink, fontSize = 13.sp, fontWeight = FontWeight.Medium)
    }
}

@Composable
private fun CreditRow(
    credit: Credit,
    card: Color,
    ink: Color,
    sub: Color,
    onClick: () -> Unit
) {
    Row(
        Modifier
            .fillMaxWidth()
            .background(card, RoundedCornerShape(16.dp))
            .clickable(onClick = onClick)
            .padding(14.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text(credit.name, color = ink, fontSize = 13.sp, fontWeight = FontWeight.Medium)
            Text(
                credit.desc, color = sub, fontSize = 11.sp,
                lineHeight = 16.sp,
                modifier = Modifier.padding(top = 2.dp)
            )
        }
        Spacer(Modifier.width(10.dp))
        Icon(
            Icons.AutoMirrored.Rounded.OpenInNew, null,
            tint = Accent, modifier = Modifier.size(16.dp)
        )
    }
}
