package com.workbuddy.s24dialogkiller;

import android.animation.ValueAnimator;
import android.content.Context;
import android.content.res.Resources;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.util.AttributeSet;
import android.view.MotionEvent;
import android.view.animation.DecelerateInterpolator;
import android.widget.CompoundButton;

/**
 * iOS 26 风格自绘开关（对照用户 iOS 设置页截图逐像素复刻）：
 *  · 轨道 50x30dp 圆角胶囊：开=绿色，关=灰色（values-night 深浅色自动切换），颜色随动画渐变
 *  · 白色圆钮 26dp：关=靠左，开=靠右，280ms 减速滑动；带柔和投影
 *  · 对侧固定标记（iOS 二进制隐喻，随动画淡入淡出）：
 *      开态 → 左端白色细竖条「1」（2.5x9.5dp，距左端 12dp）
 *      关态 → 右端灰色细圆环「0」（r4.2dp，1.5dp 描边，距右端 12dp）
 *  · 按压时圆钮轻微横向拉伸（果冻感），松开回弹
 *  · 滑动与拉伸动画使用各自独立的 ValueAnimator，互不打断（防止圆钮卡在椭圆态）
 */
public class IosSwitch extends CompoundButton {

    // ==== 尺寸按用户 iOS 26 截图实测等比缩至 50x30 ====
    private static final int W_DP = 50, H_DP = 30;
    private static final int THUMB_DP = 26;                      // 圆钮（占高约 87%）
    private static final float PAD_DP = 2f;
    private static final float BAR_W_DP = 1.5f, BAR_H_DP = 10f;  // 「1」竖条（iOS 实测仅约 1.1-1.5dp 宽）
    private static final int MARK_INSET_DP = 12;                 // 竖条/圆环中心距端头
    private static final float RING_R_DP = 4.2f, RING_STROKE_DP = 1.5f; // 「0」圆环
    private static final float EXPAND_DP = 4f;                   // 按压拉伸量
    private static final long ANIM_MS = 280, PRESS_MS = 150;

    private static final int FALLBACK_TRACK_ON = 0xFF30D158;
    private static final int FALLBACK_TRACK_OFF = 0xFF39393D;

    private final Paint mTrackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mMarkPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mThumbPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF mRect = new RectF();

    private int mTrackOn = FALLBACK_TRACK_ON;
    private int mTrackOff = FALLBACK_TRACK_OFF;

    /** 滑动进度：0=关 1=开 */
    private float mT = 0f;
    /** 按压拉伸进度：0=正常 */
    private float mExpand = 0f;
    private ValueAnimator mSlide, mPress;

    public IosSwitch(Context context) {
        super(context);
        init();
    }

    public IosSwitch(Context context, AttributeSet attrs) {
        super(context, attrs);
        init();
    }

    public IosSwitch(Context context, AttributeSet attrs, int defStyle) {
        super(context, attrs, defStyle);
        init();
    }

    private void init() {
        Resources r = getResources();
        String pkg = getContext().getPackageName();
        int idOn = r.getIdentifier("switch_track_on", "color", pkg);
        int idOff = r.getIdentifier("switch_track_off", "color", pkg);
        try {
            if (idOn != 0) mTrackOn = r.getColor(idOn);
            if (idOff != 0) mTrackOff = r.getColor(idOff);
        } catch (Throwable ignored) { }
        setClickable(true);
        mT = isChecked() ? 1f : 0f;
        // 圆钮柔和投影需要软件层渲染 shadowLayer
        setLayerType(LAYER_TYPE_SOFTWARE, null);
        mThumbPaint.setColor(0xFFFFFFFF);
        mThumbPaint.setShadowLayer(dp(2f), 0f, dp(1f), 0x2E000000);
    }

    private float dp(float v) {
        return v * getResources().getDisplayMetrics().density;
    }

    @Override
    public void setChecked(boolean checked) {
        boolean old = isChecked();
        super.setChecked(checked);
        if (old == checked) {
            mT = checked ? 1f : 0f;
            invalidate();
            return;
        }
        // 已上屏的控件跑滑动动画；初始化阶段直接落位
        if (isLaidOut()) {
            startSlide(mT, checked ? 1f : 0f);
        } else {
            mT = checked ? 1f : 0f;
            invalidate();
        }
    }

    /** 滑动动画（独立动画器，不取消按压动画） */
    private void startSlide(float from, float to) {
        if (mSlide != null) mSlide.cancel();
        mSlide = ValueAnimator.ofFloat(from, to);
        mSlide.setDuration(ANIM_MS);
        mSlide.setInterpolator(new DecelerateInterpolator(1.8f));
        mSlide.addUpdateListener(new ValueAnimator.AnimatorUpdateListener() {
            @Override
            public void onAnimationUpdate(ValueAnimator a) {
                mT = (Float) a.getAnimatedValue();
                invalidate();
            }
        });
        mSlide.start();
    }

    /** 按压拉伸动画（独立动画器，不取消滑动动画） */
    private void startPress(float to) {
        if (mPress != null) mPress.cancel();
        mPress = ValueAnimator.ofFloat(mExpand, to);
        mPress.setDuration(PRESS_MS);
        mPress.setInterpolator(new DecelerateInterpolator(2f));
        mPress.addUpdateListener(new ValueAnimator.AnimatorUpdateListener() {
            @Override
            public void onAnimationUpdate(ValueAnimator a) {
                mExpand = (Float) a.getAnimatedValue();
                invalidate();
            }
        });
        mPress.start();
    }

    @Override
    public boolean onTouchEvent(MotionEvent event) {
        switch (event.getActionMasked()) {
            case MotionEvent.ACTION_DOWN:
                startPress(1f);
                break;
            case MotionEvent.ACTION_UP:
            case MotionEvent.ACTION_CANCEL:
                startPress(0f);
                break;
        }
        return super.onTouchEvent(event);
    }

    @Override
    protected void onMeasure(int widthSpec, int heightSpec) {
        setMeasuredDimension((int) dp(W_DP), (int) dp(H_DP));
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float w = getWidth(), h = getHeight();
        float t = mT;

        // 1) 轨道：颜色随进度渐变
        mTrackPaint.setColor(lerpColor(mTrackOff, mTrackOn, t));
        mRect.set(0, 0, w, h);
        canvas.drawRoundRect(mRect, h / 2f, h / 2f, mTrackPaint);

        float thumbR = dp(THUMB_DP) / 2f;
        float cxLeft = dp(PAD_DP) + thumbR;
        float cxRight = w - dp(PAD_DP) - thumbR;

        // 2) 开态标记：白细竖条「1」（固定于距左端 12dp 处，随 t 淡入）
        mMarkPaint.setStyle(Paint.Style.FILL);
        mMarkPaint.setColor(0xFFFFFFFF);
        mMarkPaint.setAlpha((int) (235 * t));
        float bw = dp(BAR_W_DP), bh = dp(BAR_H_DP);
        float barCx = dp(MARK_INSET_DP);
        mRect.set(barCx - bw / 2f, h / 2f - bh / 2f, barCx + bw / 2f, h / 2f + bh / 2f);
        canvas.drawRoundRect(mRect, bw / 2f, bw / 2f, mMarkPaint);

        // 3) 关态标记：灰细圆环「0」（固定于距右端 12dp 处，随 1-t 淡入）
        mMarkPaint.setColor(0xFF8E8E93);
        mMarkPaint.setAlpha((int) (150 * (1f - t)));
        mMarkPaint.setStyle(Paint.Style.STROKE);
        mMarkPaint.setStrokeWidth(dp(RING_STROKE_DP));
        canvas.drawCircle(w - dp(MARK_INSET_DP), h / 2f, dp(RING_R_DP), mMarkPaint);
        mMarkPaint.setStyle(Paint.Style.FILL);
        mMarkPaint.setAlpha(255);

        // 4) 白色圆钮：滑动 + 按压横向拉伸（果冻感）；高始终不变，保证松开后为正圆
        float cx = cxLeft + (cxRight - cxLeft) * t;
        float kw = thumbR * 2f + dp(EXPAND_DP) * mExpand;
        mRect.set(cx - kw / 2f, h / 2f - thumbR, cx + kw / 2f, h / 2f + thumbR);
        canvas.drawRoundRect(mRect, thumbR, thumbR, mThumbPaint);
    }

    @Override
    protected void onDetachedFromWindow() {
        super.onDetachedFromWindow();
        if (mSlide != null) {
            mSlide.cancel();
            mSlide = null;
        }
        if (mPress != null) {
            mPress.cancel();
            mPress = null;
        }
    }

    private static int lerpColor(int off, int on, float t) {
        int a = (int) (Color.alpha(off) + (Color.alpha(on) - Color.alpha(off)) * t);
        int r = (int) (Color.red(off) + (Color.red(on) - Color.red(off)) * t);
        int g = (int) (Color.green(off) + (Color.green(on) - Color.green(off)) * t);
        int b = (int) (Color.blue(off) + (Color.blue(on) - Color.blue(off)) * t);
        return Color.argb(a, r, g, b);
    }
}
