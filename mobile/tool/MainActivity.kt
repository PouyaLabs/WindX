package com.windbro.windbro_mobile

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import java.io.File
import kotlin.concurrent.thread
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    private val installAction = "com.windbro.INSTALL_STATUS"
    private val ike by lazy { Ikev2(this) }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (!ike.onActivityResult(requestCode, resultCode)) super.onActivityResult(requestCode, resultCode, data)
    }

    // Android answers the install request here; the person always confirms it on screen
    private val installStatus = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, -999)
            if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                val confirm = if (Build.VERSION.SDK_INT >= 33) {
                    intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                }
                if (confirm != null) startActivity(confirm)
            } else if (status != PackageInstaller.STATUS_SUCCESS) {
                val why = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                Toast.makeText(context, "Update not installed: $why", Toast.LENGTH_LONG).show()
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val filter = IntentFilter(installAction)
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(installStatus, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(installStatus, filter)
        }
    }

    override fun onDestroy() {
        unregisterReceiver(installStatus)
        super.onDestroy()
    }

    private fun install(path: String) {
        val apk = File(path)
        val installer = packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setAppPackageName(packageName)
        val id = installer.createSession(params)
        installer.openSession(id).use { session ->
            session.openWrite("apk", 0, apk.length()).use { out ->
                apk.inputStream().use { it.copyTo(out) }
                session.fsync(out)
            }
            var flags = PendingIntent.FLAG_UPDATE_CURRENT
            if (Build.VERSION.SDK_INT >= 31) flags = flags or PendingIntent.FLAG_MUTABLE
            val answer = Intent(installAction).setPackage(packageName)
            session.commit(PendingIntent.getBroadcast(this, id, answer, flags).intentSender)
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "windbro/native")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "ikeSupported" -> result.success(ike.supported())
                    "ikeStart" -> if (Build.VERSION.SDK_INT >= 30) {
                        ike.start(call.argument<String>("server")!!, call.argument<String>("user")!!,
                            call.argument<String>("password")!!, result)
                    } else {
                        result.error("ikev2", "IKEv2 needs Android 11 or newer.", null)
                    }
                    "ikeStop" -> {
                        ike.stop()
                        result.success(null)
                    }
                    "ikeUp" -> result.success(ike.up())
                    "ikeBytes" -> result.success(ike.bytes())
                    "packageName" -> result.success(packageName)
                    "abi" -> result.success(Build.SUPPORTED_ABIS.first())
                    "cacheDir" -> result.success(cacheDir.absolutePath)
                    "install" -> {
                        val path = call.argument<String>("path")!!
                        thread {
                            try {
                                install(path)
                                runOnUiThread { result.success(null) }
                            } catch (e: Exception) {
                                runOnUiThread { result.error("install", e.message, null) }
                            }
                        }
                    }
                    "notify" -> {
                        notifyUser(call.argument<String>("title"), call.argument<String>("text"))
                        result.success(null)
                    }
                    else -> result.notImplemented()
                }
            }
    }

    private fun notifyUser(title: String?, text: String?) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel("data", "Data warnings", NotificationManager.IMPORTANCE_HIGH)
            )
            Notification.Builder(this, "data")
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        manager.notify(
            7,
            builder.setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle(title)
                .setContentText(text)
                .setAutoCancel(true)
                .build()
        )
    }
}
