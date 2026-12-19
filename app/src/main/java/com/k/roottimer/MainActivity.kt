package com.k.roottimer

import android.content.pm.PackageManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import com.k.roottimer.exploit.Engine
import com.k.roottimer.exploit.Prefs
import com.k.roottimer.shizuku.Shell
import com.k.roottimer.ui.AboutScreen
import com.k.roottimer.ui.AppScaffold
import com.k.roottimer.ui.LogScreen
import com.k.roottimer.ui.RootScreen
import kotlinx.coroutines.launch
import rikka.shizuku.Shizuku

class MainActivity : ComponentActivity() {

    /** 权限结果监听器要留着引用：Activity 重建时必须注销，否则会一直累积。 */
    private var permissionListener: Shizuku.OnRequestPermissionResultListener? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // 只在真正被授予时重置 UI；拒绝授权没必要清状态
        val listener = Shizuku.OnRequestPermissionResultListener { code, grant ->
            if (code == Shell.PERMISSION_REQUEST_CODE &&
                grant == PackageManager.PERMISSION_GRANTED
            ) {
                Engine.reset()
            }
        }
        permissionListener = listener
        runCatching { Shizuku.addRequestPermissionResultListener(listener) }

        setContent {
            val isLight = !isSystemInDarkTheme()
            var tab by remember { mutableIntStateOf(0) }
            val state by Engine.state.collectAsState()
            val ctx = LocalContext.current

            // 底栏显隐开关：状态提到这里，开关切完 AppScaffold 立刻重组生效，
            // 不用先切到别的页再回来（原来在 AppScaffold 里直接读 Prefs 不会触发重组）
            var barAutoHide by remember { mutableStateOf(Prefs.barAutoHide(ctx)) }

            // ★ 用 rememberCoroutineScope 而不是 lifecycleScope：
            //   lifecycleScope 绑在 Activity 上，Compose 重组时闭包可能捕获到旧引用；
            //   且 Activity 一旦 stopped，launch 会被挂起，点按钮就"没反应"。
            val scope = rememberCoroutineScope()

            AppScaffold(
                selectedTab = tab,
                onTabSelected = { tab = it },
                isLight = isLight,
                barAutoHide = barAutoHide
            ) { index ->
                when (index) {
                    0 -> RootScreen(
                        state = state,
                        isLight = isLight,
                        onStart = {
                            scope.launch { Engine.start(ctx.applicationContext) }
                        },
                        onGrant = { Shell.requestPermission() }
                    )
                    1 -> LogScreen(isLight = isLight)
                    else -> AboutScreen(
                        isLight = isLight,
                        barAutoHide = barAutoHide,
                        onBarAutoHideChange = { on ->
                            barAutoHide = on
                            Prefs.setBarAutoHide(ctx.applicationContext, on)
                        }
                    )
                }
            }
        }
    }

    override fun onDestroy() {
        permissionListener?.let { listener ->
            runCatching { Shizuku.removeRequestPermissionResultListener(listener) }
        }
        permissionListener = null
        super.onDestroy()
    }
}
