package com.windbro.windbro_mobile

import android.annotation.TargetApi
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Ikev2VpnProfile
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.TrafficStats
import android.net.VpnManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.MethodChannel

/** IKEv2 through Android's own VPN (Android 11 and newer). The engine has no IKEv2. */
class Ikev2(private val activity: Activity) {
    private val consentRequest = 7102
    private val main = Handler(Looper.getMainLooper())
    private val prefs get() = activity.getSharedPreferences("ikev2", Context.MODE_PRIVATE)
    private val cm get() = activity.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private var afterConsent: ((Boolean) -> Unit)? = null
    private var cancel: (() -> Unit)? = null // ends the attempt that is waiting

    fun supported(): Boolean = Build.VERSION.SDK_INT >= 30 &&
        activity.packageManager.hasSystemFeature(PackageManager.FEATURE_IPSEC_TUNNELS)

    fun onActivityResult(requestCode: Int, resultCode: Int): Boolean {
        if (requestCode != consentRequest) return false
        afterConsent?.invoke(resultCode == Activity.RESULT_OK)
        afterConsent = null
        return true
    }

    @TargetApi(30)
    private fun manager() = activity.getSystemService(VpnManager::class.java)

    @TargetApi(30)
    fun start(server: String, user: String, password: String, result: MethodChannel.Result) {
        if (!supported()) {
            result.error("ikev2", "This phone has no built-in IKEv2 (Android 11 or newer is needed).", null)
            return
        }
        stop()
        var done = false
        var callback: ConnectivityManager.NetworkCallback? = null
        fun finish(problem: String?) {
            if (done) return
            done = true
            cancel = null
            callback?.let { runCatching { cm.unregisterNetworkCallback(it) } }
            if (problem == null) {
                prefs.edit().putBoolean("on", true).apply()
                result.success(null)
            } else {
                stop()
                result.error("ikev2", problem, null)
            }
        }
        cancel = { finish("cancelled") }

        fun dial() {
            if (done) return
            try {
                // a VPN that is still closing must not be taken for this one
                @Suppress("DEPRECATION")
                val before = cm.allNetworks.filter { isVpn(it) }.toSet()
                val cb = object : ConnectivityManager.NetworkCallback() {
                    override fun onAvailable(network: Network) {
                        if (network !in before) main.post { finish(null) }
                    }
                }
                val request = NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                    .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build()
                cm.registerNetworkCallback(request, cb)
                callback = cb
                @Suppress("DEPRECATION")
                manager().startProvisionedVpnProfile()
                main.postDelayed({ finish("The IKEv2 server did not answer.") }, 20000)
            } catch (e: Exception) {
                finish(e.message ?: e.javaClass.simpleName)
            }
        }

        try {
            val profile = Ikev2VpnProfile.Builder(server, user)
                .setAuthUsernamePassword(user, password, null)
                .setBypassable(false)
                .setMetered(false)
                .setMaxMtu(1280)
                .build()
            val consent: Intent? = manager().provisionVpnProfile(profile)
            if (consent == null) {
                main.postDelayed({ dial() }, 500)
            } else {
                afterConsent = { allowed -> if (allowed) dial() else finish("VPN permission was not given.") }
                activity.startActivityForResult(consent, consentRequest)
            }
        } catch (e: Exception) {
            finish(e.message ?: e.javaClass.simpleName)
        }
    }

    fun stop() {
        val waiting = cancel
        cancel = null
        waiting?.invoke()
        prefs.edit().putBoolean("on", false).apply()
        if (Build.VERSION.SDK_INT >= 30) stopPlatform()
    }

    @TargetApi(30)
    private fun stopPlatform() {
        runCatching { manager().stopProvisionedVpnProfile() } // nothing to stop is fine
    }

    private fun isVpn(network: Network) =
        cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true

    /** True while the IKEv2 connection this app started is still up. */
    fun up(): Boolean = prefs.getBoolean("on", false) && cm.activeNetwork?.let { isVpn(it) } == true

    /** [received, sent] of the VPN interface; Android 12 and newer, otherwise null. */
    fun bytes(): List<Long>? {
        if (Build.VERSION.SDK_INT < 31) return null
        val name = cm.activeNetwork?.let { cm.getLinkProperties(it)?.interfaceName } ?: return null
        return listOf(TrafficStats.getRxBytes(name), TrafficStats.getTxBytes(name))
    }
}
