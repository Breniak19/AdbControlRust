package com.breniak19.adbcontrol

import android.Manifest
import android.app.Activity
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Base64
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.RemoteInput
import androidx.core.content.ContextCompat
import app.tauri.annotation.Command
import app.tauri.annotation.Permission
import app.tauri.annotation.PermissionCallback
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream

@TauriPlugin(
  permissions = [
    Permission(
      strings = [
        Manifest.permission.POST_NOTIFICATIONS,
        Manifest.permission.NEARBY_WIFI_DEVICES
      ],
      alias = "runtime"
    )
  ]
)
class AdbNativePlugin(private val activity: Activity) : Plugin(activity) {
  companion object {
    const val INBOX_FILE = "adb_native_inbox.json"
    const val CHANNEL_ID = "adb_pairing"
    const val NOTIFICATION_ID = 4201
    const val KEY_CODE = "adb_pair_code"
    const val ACTION_CODE = "com.breniak19.adbcontrol.action.PAIR_CODE"
    const val ACTION_TCPIP = "com.breniak19.adbcontrol.action.TCPIP"
    const val ACTION_STOP = "com.breniak19.adbcontrol.action.STOP"
    const val SERVICE_PAIRING = "_adb-tls-pairing._tcp"
    const val SERVICE_CONNECT = "_adb-tls-connect._tcp"
    const val DISCOVERY_WINDOW_MS = 3200L
  }

  private val mainHandler = Handler(Looper.getMainLooper())
  private val discoveryQueue = ArrayDeque<() -> Unit>()
  private var discoveryBusy = false
  private val localAppsLock = Any()
  private var cachedLocalApps: JSObject? = null
  private var localAppsLoading = false
  private val pendingLocalApps = ArrayList<Invoke>()

  private fun isGranted(permission: String): Boolean {
    return ContextCompat.checkSelfPermission(activity, permission) ==
      PackageManager.PERMISSION_GRANTED
  }

  private fun permissionResult(): JSObject {
    val result = JSObject()
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      val notifications = isGranted(Manifest.permission.POST_NOTIFICATIONS)
      val nearby = isGranted(Manifest.permission.NEARBY_WIFI_DEVICES)
      result.put("notifications", notifications)
      result.put("nearby", nearby)
      result.put("all", notifications && nearby)
    } else {
      val notifications = NotificationManagerCompat.from(activity).areNotificationsEnabled()
      result.put("notifications", notifications)
      result.put("nearby", true)
      result.put("all", notifications)
    }
    return result
  }

  @Command
  fun ensurePermissions(invoke: Invoke) {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
      invoke.resolve(permissionResult())
      return
    }
    val current = permissionResult()
    if (current.optBoolean("all", false)) {
      invoke.resolve(current)
      return
    }
    activity.runOnUiThread {
      try {
        requestPermissionForAlias("runtime", invoke, "runtimePermissionResult")
      } catch (e: Exception) {
        invoke.reject("No se pudieron solicitar los permisos: ${e.message}")
      }
    }
  }

  @PermissionCallback
  fun runtimePermissionResult(invoke: Invoke) {
    invoke.resolve(permissionResult())
  }

  @Command
  fun permissionStatus(invoke: Invoke) {
    invoke.resolve(permissionResult())
  }

  @Command
  fun getInboxPath(invoke: Invoke) {
    invoke.resolveObject(inboxFile(activity).absolutePath)
  }

  @Command
  fun getStoragePaths(invoke: Invoke) {
    val result = JSObject()
    result.put("files", activity.filesDir.absolutePath)
    result.put("cache", activity.cacheDir.absolutePath)
    invoke.resolve(result)
  }

  @Command
  fun openExternalUrl(invoke: Invoke) {
    val args = invoke.getArgs()
    val url = args.optString("url", "").trim()
    if (!url.startsWith("https://") && !url.startsWith("http://")) {
      invoke.reject("URL inválida")
      return
    }
    activity.runOnUiThread {
      try {
        val intent = Intent(Intent.ACTION_VIEW, android.net.Uri.parse(url))
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        activity.startActivity(intent)
        val result = JSObject()
        result.put("ok", true)
        invoke.resolve(result)
      } catch (e: Exception) {
        invoke.reject("No se pudo abrir el navegador: ${e.message}")
      }
    }
  }

  @Command
  fun getLocalApps(invoke: Invoke) {
    synchronized(localAppsLock) {
      val cached = cachedLocalApps
      if (cached != null) {
        invoke.resolve(cached)
        return
      }
      pendingLocalApps.add(invoke)
      if (localAppsLoading) return
      localAppsLoading = true
    }
    Thread {
      try {
        val pm = activity.packageManager
        @Suppress("DEPRECATION")
        val installed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
          pm.getInstalledApplications(
            PackageManager.ApplicationInfoFlags.of(PackageManager.GET_META_DATA.toLong())
          )
        } else {
          pm.getInstalledApplications(PackageManager.GET_META_DATA)
        }
        val result = JSObject()
        for (info in installed) {
          val pkg = info.packageName ?: continue
          val entry = JSObject()
          val label = try {
            pm.getApplicationLabel(info).toString().trim()
          } catch (_: Exception) {
            ""
          }
          entry.put("label", label.ifEmpty { pkg })
          try {
            val drawable = info.loadIcon(pm)
            val icon = drawableToPngBase64(drawable, 64)
            if (icon != null) entry.put("iconBase64", icon)
          } catch (_: Exception) {
          }
          result.put(pkg, entry)
        }
        synchronized(localAppsLock) {
          cachedLocalApps = result
          localAppsLoading = false
          val pending = ArrayList(pendingLocalApps)
          pendingLocalApps.clear()
          activity.runOnUiThread {
            for (p in pending) p.resolve(result)
          }
        }
      } catch (e: Exception) {
        synchronized(localAppsLock) {
          localAppsLoading = false
          val pending = ArrayList(pendingLocalApps)
          pendingLocalApps.clear()
          activity.runOnUiThread {
            for (p in pending) {
              p.reject("No se pudieron leer las apps locales: ${e.message}")
            }
          }
        }
      }
    }.start()
  }

  private fun drawableToPngBase64(drawable: Drawable, size: Int): String? {
    return try {
      val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
      val canvas = Canvas(bitmap)
      drawable.setBounds(0, 0, size, size)
      drawable.draw(canvas)
      val out = ByteArrayOutputStream()
      bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
      Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
    } catch (_: Exception) {
      null
    } catch (_: OutOfMemoryError) {
      null
    }
  }

  @Command
  fun startPairingMode(invoke: Invoke) {
    val ok = PairingNotifications.show(
      activity,
      "Emparejamiento ADB",
      "Abre Depuración inalámbrica › Emparejar dispositivo con código y toca aquí para escribir el código de 6 dígitos.",
      false
    )
    if (ok) {
      val result = JSObject()
      result.put("active", true)
      result.put("message", "Modo notificación activo")
      invoke.resolve(result)
    } else {
      invoke.reject("No se pudo mostrar la notificación. Concede el permiso de notificaciones.")
    }
  }

  @Command
  fun stopPairingMode(invoke: Invoke) {
    PairingNotifications.cancel(activity)
    val result = JSObject()
    result.put("active", false)
    invoke.resolve(result)
  }

  @Command
  fun updateNotification(invoke: Invoke) {
    val args = invoke.getArgs()
    val title = args.optString("title", "ADB Control")
    val text = args.optString("text", "")
    val showTcpip = args.optBoolean("showTcpip", false)
    val ok = PairingNotifications.show(activity, title, text, showTcpip)
    val result = JSObject()
    result.put("active", ok)
    invoke.resolve(result)
  }

  @Command
  fun discover(invoke: Invoke) {
    mainHandler.post {
      discoveryQueue.addLast { startDiscovery(invoke) }
      if (!discoveryBusy) {
        discoveryBusy = true
        startNextDiscovery()
      }
    }
  }

  private fun startNextDiscovery() {
    val next = discoveryQueue.removeFirstOrNull()
    if (next == null) {
      discoveryBusy = false
      return
    }
    next()
  }

  private fun startDiscovery(invoke: Invoke) {
    val nsd = activity.getSystemService(Context.NSD_SERVICE) as? NsdManager
    if (nsd == null) {
      invoke.reject("El servicio de descubrimiento mDNS no está disponible en este dispositivo.")
      startNextDiscovery()
      return
    }
    val run = DiscoveryRun(nsd, mainHandler) { pairing, connect, error ->
      if (error != null && pairing.isEmpty() && connect.isEmpty()) {
        invoke.reject(error)
      } else {
        val result = JSObject()
        val pairingArray = JSArray()
        for (item in pairing) {
          pairingArray.put(serviceJson(item))
        }
        val connectArray = JSArray()
        for (item in connect) {
          connectArray.put(serviceJson(item))
        }
        result.put("pairing", pairingArray)
        result.put("connect", connectArray)
        invoke.resolve(result)
      }
      startNextDiscovery()
    }
    try {
      run.start()
    } catch (e: Exception) {
      invoke.reject("No se pudo iniciar el descubrimiento mDNS: ${e.message}")
      startNextDiscovery()
    }
  }

  private fun serviceJson(item: DiscoveredService): JSObject {
    val obj = JSObject()
    obj.put("name", item.name)
    obj.put("host", item.host)
    obj.put("port", if (item.port in 1..65535) item.port else 0)
    obj.put("type", item.type)
    return obj
  }
}

internal data class DiscoveredService(
  val name: String,
  val host: String,
  val port: Int,
  val type: String
)

internal class DiscoveryRun(
  private val nsd: NsdManager,
  private val handler: Handler,
  private val onDone: (List<DiscoveredService>, List<DiscoveredService>, String?) -> Unit
) {
  private val pairing = LinkedHashMap<String, DiscoveredService>()
  private val connect = LinkedHashMap<String, DiscoveredService>()
  private val queue = ArrayDeque<Pair<String, NsdServiceInfo>>()
  private val requested = HashSet<String>()
  private val activeTypes = HashSet<String>()
  private val listeners = mutableListOf<ActiveListener>()
  private var resolving = false
  private var accepting = true
  private var stopping = false
  private var finished = false
  private var fatalError: String? = null
  private var forcePosted = false

  private class ActiveListener(
    val type: String,
    val listener: NsdManager.DiscoveryListener,
    var registered: Boolean
  )

  private val stopRunnable = Runnable { beginStop() }
  private val forceRunnable = Runnable { complete() }

  fun start() {
    register(AdbNativePlugin.SERVICE_PAIRING)
    register(AdbNativePlugin.SERVICE_CONNECT)
    handler.postDelayed(stopRunnable, AdbNativePlugin.DISCOVERY_WINDOW_MS)
  }

  private fun register(serviceType: String) {
    activeTypes.add(serviceType)
    var entry: ActiveListener? = null
    val listener = object : NsdManager.DiscoveryListener {
      override fun onDiscoveryStarted(regType: String) {}

      override fun onServiceFound(serviceInfo: NsdServiceInfo) {
        handler.post {
          if (!accepting || finished) return@post
          val name = serviceInfo.serviceName ?: ""
          val key = "$serviceType|$name"
          if (!requested.add(key)) return@post
          queue.addLast(Pair(serviceType, serviceInfo))
          drain()
        }
      }

      override fun onServiceLost(serviceInfo: NsdServiceInfo) {}

      override fun onDiscoveryStopped(serviceType: String) {}

      override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
        handler.post {
          entry?.registered = false
          activeTypes.remove(serviceType)
          if (activeTypes.isEmpty() && fatalError == null) {
            fatalError = "Error de mDNS al iniciar $serviceType (código $errorCode)."
          }
        }
      }

      override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
    }
    entry = ActiveListener(serviceType, listener, true)
    listeners.add(entry)
    try {
      nsd.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, listener)
    } catch (e: Exception) {
      entry.registered = false
      activeTypes.remove(serviceType)
      if (fatalError == null) {
        fatalError = e.message ?: "No se pudo iniciar el descubrimiento mDNS."
      }
    }
  }

  private fun drain() {
    if (finished) return
    if (resolving) return
    val next = queue.removeFirstOrNull()
    if (next == null) {
      if (stopping) complete()
      return
    }
    resolving = true
    val type = next.first
    val info = next.second
    val fallbackName = info.serviceName ?: ""
    try {
      nsd.resolveService(info, object : NsdManager.ResolveListener {
        override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
          handler.post {
            resolving = false
            drain()
          }
        }

        override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
          handler.post {
            val host = serviceInfo.host?.hostAddress ?: ""
            val port = serviceInfo.port
            if (host.isNotEmpty() && port > 0) {
              val name = serviceInfo.serviceName ?: fallbackName
              val item = DiscoveredService(name, host, port, type)
              val target = if (type == AdbNativePlugin.SERVICE_PAIRING) pairing else connect
              target["$host:$port|$name"] = item
            }
            resolving = false
            drain()
          }
        }
      })
    } catch (e: Exception) {
      resolving = false
      handler.post { drain() }
    }
  }

  private fun beginStop() {
    if (finished || stopping) return
    accepting = false
    stopping = true
    for (entry in listeners) {
      if (entry.registered) {
        try {
          nsd.stopServiceDiscovery(entry.listener)
        } catch (_: Exception) {
        }
        entry.registered = false
      }
    }
    if (!resolving && queue.isEmpty()) {
      complete()
    } else if (!forcePosted) {
      forcePosted = true
      handler.postDelayed(forceRunnable, 1600L)
    }
  }

  private fun complete() {
    if (finished) return
    finished = true
    handler.removeCallbacks(stopRunnable)
    handler.removeCallbacks(forceRunnable)
    val p = pairing.values.toList()
    val c = connect.values.toList()
    val error = if (p.isEmpty() && c.isEmpty() && activeTypes.isEmpty()) fatalError else null
    onDone(p, c, error)
  }
}

internal fun inboxFile(context: Context): File = File(context.filesDir, AdbNativePlugin.INBOX_FILE)

internal fun writeInbox(context: Context, payload: JSONObject) {
  try {
    val target = inboxFile(context)
    val tmp = File(context.filesDir, "adb_native_inbox.tmp")
    FileOutputStream(tmp).use { out ->
      out.write(payload.toString().toByteArray(Charsets.UTF_8))
      out.flush()
      out.fd.sync()
    }
    if (!tmp.renameTo(target)) {
      target.delete()
      tmp.renameTo(target)
    }
  } catch (_: Exception) {
  }
}

internal object PairingNotifications {
  fun ensureChannel(context: Context) {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
    val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
    if (manager.getNotificationChannel(AdbNativePlugin.CHANNEL_ID) != null) return
    val channel = NotificationChannel(
      AdbNativePlugin.CHANNEL_ID,
      "Emparejamiento ADB",
      NotificationManager.IMPORTANCE_HIGH
    )
    channel.description = "Código de emparejamiento de depuración inalámbrica"
    channel.lockscreenVisibility = android.app.Notification.VISIBILITY_PUBLIC
    manager.createNotificationChannel(channel)
  }

  private fun canNotify(context: Context): Boolean {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      return ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
        PackageManager.PERMISSION_GRANTED
    }
    return NotificationManagerCompat.from(context).areNotificationsEnabled()
  }

  private fun immutableFlags(): Int {
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
      PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    } else {
      PendingIntent.FLAG_UPDATE_CURRENT
    }
  }

  private fun mutableFlags(): Int {
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
    } else {
      PendingIntent.FLAG_UPDATE_CURRENT
    }
  }

  private fun broadcast(
    context: Context,
    action: String,
    requestCode: Int,
    mutable: Boolean
  ): PendingIntent {
    val intent = Intent(context, PairingReplyReceiver::class.java)
    intent.action = action
    val flags = if (mutable) mutableFlags() else immutableFlags()
    return PendingIntent.getBroadcast(context, requestCode, intent, flags)
  }

  fun build(
    context: Context,
    title: String,
    text: String,
    showTcpip: Boolean
  ): android.app.Notification {
    ensureChannel(context)
    val builder = NotificationCompat.Builder(context, AdbNativePlugin.CHANNEL_ID)
      .setSmallIcon(context.applicationInfo.icon)
      .setContentTitle(title)
      .setContentText(text)
      .setStyle(NotificationCompat.BigTextStyle().bigText(text))
      .setOngoing(true)
      .setOnlyAlertOnce(false)
      .setPriority(NotificationCompat.PRIORITY_HIGH)
      .setCategory(NotificationCompat.CATEGORY_SERVICE)
      .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
      .setAutoCancel(false)

    val remoteInput = RemoteInput.Builder(AdbNativePlugin.KEY_CODE)
      .setLabel("Introduce el código de 6 dígitos")
      .build()
    val replyPending = broadcast(context, AdbNativePlugin.ACTION_CODE, 101, true)
    val replyAction = NotificationCompat.Action.Builder(
      context.applicationInfo.icon,
      "Introducir código",
      replyPending
    )
      .addRemoteInput(remoteInput)
      .setAllowGeneratedReplies(false)
      .build()
    builder.addAction(replyAction)
    builder.setContentIntent(replyPending)

    if (showTcpip) {
      val tcpipPending = broadcast(context, AdbNativePlugin.ACTION_TCPIP, 102, false)
      builder.addAction(
        context.applicationInfo.icon,
        "Activar TCP/IP 5555",
        tcpipPending
      )
    }
    val stopPending = broadcast(context, AdbNativePlugin.ACTION_STOP, 103, false)
    builder.addAction(context.applicationInfo.icon, "Detener", stopPending)
    return builder.build()
  }

  fun show(context: Context, title: String, text: String, showTcpip: Boolean): Boolean {
    if (!canNotify(context)) return false
    return try {
      val manager = NotificationManagerCompat.from(context)
      manager.notify(
        AdbNativePlugin.NOTIFICATION_ID,
        build(context, title, text, showTcpip)
      )
      true
    } catch (_: SecurityException) {
      false
    }
  }

  fun cancel(context: Context) {
    try {
      NotificationManagerCompat.from(context).cancel(AdbNativePlugin.NOTIFICATION_ID)
    } catch (_: Exception) {
    }
  }
}

class PairingReplyReceiver : BroadcastReceiver() {
  override fun onReceive(context: Context, intent: Intent?) {
    if (intent == null) return
    val action = intent.action ?: return
    val now = System.currentTimeMillis()
    when (action) {
      AdbNativePlugin.ACTION_CODE -> {
        val results = RemoteInput.getResultsFromIntent(intent)
        val raw = results?.getCharSequence(AdbNativePlugin.KEY_CODE)?.toString() ?: ""
        val code = raw.filter { it.isDigit() }.take(6)
        if (code.length != 6) {
          PairingNotifications.show(
            context,
            "Emparejamiento ADB",
            "Código inválido. Toca «Introducir código» y escribe los 6 dígitos.",
            false
          )
          return
        }
        PairingNotifications.show(
          context,
          "Emparejando ADB",
          "Código recibido. Buscando el dispositivo de emparejamiento…",
          false
        )
        val payload = JSONObject()
          .put("action", "pair")
          .put("code", code)
          .put("ts", now)
        writeInbox(context, payload)
      }

      AdbNativePlugin.ACTION_TCPIP -> {
        PairingNotifications.show(
          context,
          "ADB Control",
          "Activando TCP/IP 5555…",
          false
        )
        val payload = JSONObject()
          .put("action", "tcpip")
          .put("ts", now)
        writeInbox(context, payload)
      }

      AdbNativePlugin.ACTION_STOP -> {
        val payload = JSONObject()
          .put("action", "stop")
          .put("ts", now)
        writeInbox(context, payload)
        PairingNotifications.cancel(context)
      }
    }
  }
}
