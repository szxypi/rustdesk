import 'package:flutter_hbb/consts.dart';

/// Resolves the effective language bucket (`zh-cn`, `zh-tw`, or `en`)
/// using the same precedence as `src/lang.rs::resolve_lang`.
String resolveLanLang(String savedLang, String systemLocale) {
  String normalize(String raw) {
    final s = raw.trim().toLowerCase().replaceAll('_', '-');
    if (s.isEmpty) return '';
    if (s == 'cn' || s == 'zh-cn' || s.startsWith('zh-hans')) {
      return 'zh-cn';
    }
    if (s == 'tw' ||
        s == 'zh-tw' ||
        s == 'zh-hk' ||
        s == 'zh-mo' ||
        s.startsWith('zh-hant')) {
      return 'zh-tw';
    }
    if (s.startsWith('zh')) {
      if (!s.contains('hans') &&
          (s.contains('tw') ||
              s.contains('hk') ||
              s.contains('mo') ||
              s.contains('hant'))) {
        return 'zh-tw';
      }
      return 'zh-cn';
    }
    return 'en';
  }

  final fromSaved = normalize(savedLang);
  if (fromSaved.isNotEmpty) {
    return fromSaved;
  }
  final fromSystem = normalize(systemLocale);
  return fromSystem.isNotEmpty ? fromSystem : 'en';
}

const Map<String, Map<String, String>> kLanTranslations = {
  'LAN Address': {
    'en': 'LAN Address',
    'zh-cn': '局域网地址',
    'zh-tw': '區域網路位址',
  },
  'LAN Ready': {
    'en': 'LAN Ready',
    'zh-cn': '局域网就绪',
    'zh-tw': '區域網路就緒',
  },
  'LAN Direct Ready': {
    'en': 'LAN Direct Ready',
    'zh-cn': '局域网直连就绪',
    'zh-tw': '區域網路直連就緒',
  },
  'Starting...': {
    'en': 'Starting...',
    'zh-cn': '启动中...',
    'zh-tw': '啟動中...',
  },
  'Starting LAN service...': {
    'en': 'Starting LAN service...',
    'zh-cn': '正在启动局域网服务...',
    'zh-tw': '正在啟動區域網路服務...',
  },
  'Port in use': {
    'en': 'Port in use',
    'zh-cn': '端口被占用',
    'zh-tw': '連接埠被佔用',
  },
  'LAN port error': {
    'en': 'LAN port error',
    'zh-cn': '局域网端口异常',
    'zh-tw': '區域網路連接埠異常',
  },
  'LAN service unavailable': {
    'en': 'LAN service unavailable',
    'zh-cn': '局域网服务不可用',
    'zh-tw': '區域網路服務不可用',
  },
  'Stopped': {
    'en': 'Stopped',
    'zh-cn': '已停止',
    'zh-tw': '已停止',
  },
  'No LAN IP': {
    'en': 'No LAN IP',
    'zh-cn': '未检测到局域网 IP',
    'zh-tw': '未偵測到區域網路 IP',
  },
  'No local IPv4 detected': {
    'en': 'No local IPv4 detected',
    'zh-cn': '未检测到本机局域网 IPv4 地址',
    'zh-tw': '未偵測到本機區域網路 IPv4 位址',
  },
  'lan_desk_tip': {
    'en':
        'Other devices on your LAN can connect directly using this address and password.',
    'zh-cn': '局域网内其他设备可通过此地址和密码直接访问您的桌面。',
    'zh-tw': '區域網路內其他裝置可透過此位址與密碼直接存取您的桌面。',
  },
  'lan_id_input_tip': {
    'en': 'Enter a LAN IP (e.g. 192.168.1.100), IP:port, or local hostname.',
    'zh-cn': '输入局域网 IP（如 192.168.1.100）、IP:端口 或局域网主机名。',
    'zh-tw': '輸入區域網路 IP（如 192.168.1.100）、IP:連接埠 或區域網路主機名稱。',
  },
  'Enter LAN IP or Hostname (e.g. 192.168.1.100)': {
    'en': 'Enter LAN IP or Hostname (e.g. 192.168.1.100)',
    'zh-cn': '输入局域网 IP 或主机名（如 192.168.1.100）',
    'zh-tw': '輸入區域網路 IP 或主機名稱（如 192.168.1.100）',
  },
  'Enter Remote ID or LAN IP (e.g. 192.168.1.100)': {
    'en': 'Enter Remote ID or LAN IP (e.g. 192.168.1.100)',
    'zh-cn': '输入远端 ID 或局域网 IP（如 192.168.1.100）',
    'zh-tw': '輸入遠端 ID 或區域網路 IP（如 192.168.1.100）',
  },
  'Cloud Ready': {
    'en': 'Cloud Ready',
    'zh-cn': '云端就绪',
    'zh-tw': '雲端就緒',
  },
  'Hybrid (LAN Direct + Cloud)': {
    'en': 'Hybrid (LAN Direct + Cloud)',
    'zh-cn': '混合模式（局域网直连 + 云端中继）',
    'zh-tw': '混合模式（區域網路直連 + 雲端中繼）',
  },
  'hybrid_desk_tip': {
    'en':
        'Connect directly via LAN IP/port or remotely via your ID and password.',
    'zh-cn': '可通过局域网地址直连，或通过 ID 与密码进行远程云控访问。',
    'zh-tw': '可透過區域網路位址直連，或透過 ID 與密碼進行遠端雲控存取。',
  },
  'hybrid_about_banner': {
    'en':
        'RustDesk LAN + Cloud Edition\nDirect encrypted LAN & cloud remote desktop (2K/4K 60-144 FPS)',
    'zh-cn': 'RustDesk 局域网直连 + 云控版\n局域网加密直连与云端远程桌面（支持 2K/4K 60-144 FPS）',
    'zh-tw': 'RustDesk 區域網路直連 + 雲控版\n區域網路加密直連與雲端遠端桌面（支援 2K/4K 60-144 FPS）',
  },
  'Click to copy': {
    'en': 'Click to copy',
    'zh-cn': '点击复制',
    'zh-tw': '點擊複製',
  },
  'Scan': {
    'en': 'Scan',
    'zh-cn': '扫描',
    'zh-tw': '掃描',
  },
  'Scan LAN': {
    'en': 'Scan LAN',
    'zh-cn': '扫描局域网',
    'zh-tw': '掃描區域網路',
  },
  'Scanning LAN...': {
    'en': 'Scanning LAN...',
    'zh-cn': '正在扫描局域网...',
    'zh-tw': '正在掃描區域網路...',
  },
  'Network Settings': {
    'en': 'Network Settings',
    'zh-cn': '网络设置',
    'zh-tw': '網路設定',
  },
  'LAN Network': {
    'en': 'LAN Network',
    'zh-cn': '局域网网络',
    'zh-tw': '區域網路',
  },
  'Local IPv4 Addresses': {
    'en': 'Local IPv4 Addresses',
    'zh-cn': '本机局域网 IPv4 地址',
    'zh-tw': '本機區域網路 IPv4 位址',
  },
  'No active LAN IPv4 address detected': {
    'en': 'No active LAN IPv4 address detected',
    'zh-cn': '未检测到可用的局域网 IPv4 地址',
    'zh-tw': '未偵測到可用的區域網路 IPv4 位址',
  },
  'Direct Listen Port (default 21118)': {
    'en': 'Direct Listen Port (default 21118)',
    'zh-cn': '直连监听端口（默认 21118）',
    'zh-tw': '直連監聽連接埠（預設 21118）',
  },
  'Port bind error': {
    'en': 'Port bind error',
    'zh-cn': '端口绑定失败',
    'zh-tw': '連接埠繫結失敗',
  },
  'Default Frame Rate (FPS)': {
    'en': 'Default Frame Rate (FPS)',
    'zh-cn': '默认帧率 (FPS)',
    'zh-tw': '預設幀率 (FPS)',
  },
  'Mode': {
    'en': 'Mode',
    'zh-cn': '运行模式',
    'zh-tw': '運作模式',
  },
  'LAN-Only Direct (Zero Cloud Servers)': {
    'en': 'LAN-Only Direct (Zero Cloud Servers)',
    'zh-cn': '纯局域网直连（无云端服务器）',
    'zh-tw': '純區域網路直連（無雲端伺服器）',
  },
  'lan_about_banner': {
    'en':
        'RustDesk LAN Edition\nDirect encrypted LAN remote desktop (2K/4K 60-144 FPS)',
    'zh-cn': 'RustDesk 局域网直连版\n局域网加密直连远程桌面（支持 2K/4K 60-144 FPS）',
    'zh-tw': 'RustDesk 區域網路直連版\n區域網路加密直連遠端桌面（支援 2K/4K 60-144 FPS）',
  },
  'lan_port_badge': {
    'en': 'Port {port}',
    'zh-cn': '端口 {port}',
    'zh-tw': '連接埠 {port}',
  },
  'System Service (Lock Screen & UAC)': {
    'en': 'System Service (Lock Screen & UAC)',
    'zh-cn': '系统服务（锁屏与 UAC 控制）',
    'zh-tw': '系統服務（鎖定畫面與 UAC 控制）',
  },
  'Windows System Service Running (Lock Screen & UAC Supported)': {
    'en': 'System Service Running (Lock Screen & UAC Supported)',
    'zh-cn': '系统服务运行中（支持锁屏与 UAC 远程操作）',
    'zh-tw': '系統服務執行中（支援鎖定畫面與 UAC 遠端操作）',
  },
  'User Mode (Cannot control Lock Screen or UAC)': {
    'en': 'User Mode (Cannot control Lock Screen or UAC)',
    'zh-cn': '用户模式运行（锁屏/UAC 界面无法远程操作）',
    'zh-tw': '使用者模式執行（鎖定畫面/UAC 介面無法遠端操作）',
  },
  'System Service Installed (Stopped)': {
    'en': 'System Service Installed (Stopped)',
    'zh-cn': '系统服务已注册（未启动）',
    'zh-tw': '系統服務已註冊（未啟動）',
  },
  'Enable System Service (UAC)': {
    'en': 'Enable System Service (UAC)',
    'zh-cn': '启用系统服务（需管理员授权）',
    'zh-tw': '啟用系統服務（需系統管理員授權）',
  },
  'Stop & Uninstall Service': {
    'en': 'Stop & Uninstall Service',
    'zh-cn': '停止并卸载系统服务',
    'zh-tw': '停止並解除安裝系統服務',
  },
  'Starting System Service...': {
    'en': 'Starting System Service...',
    'zh-cn': '正在注册并启动系统服务...',
    'zh-tw': '正在註冊並啟動系統服務...',
  },
  'Stopping System Service...': {
    'en': 'Stopping System Service...',
    'zh-cn': '正在停止并卸载系统服务...',
    'zh-tw': '正在停止並解除安裝系統服務...',
  },
  'win_service_desc_tip': {
    'en':
        'Registers the isolated RustDeskLAN LocalSystem service so this PC can be controlled on Windows Lock Screen, Ctrl+Alt+Del, and UAC prompts without affecting official RustDesk.',
    'zh-cn':
        '注册独立的 RustDeskLAN 系统服务，可在 Windows 锁屏界面、Ctrl+Alt+Del 及 UAC 弹窗中继续远程操作，且与官方 RustDesk 完全共存互不冲突。',
    'zh-tw':
        '註冊獨立的 RustDeskLAN 系統服務，可在 Windows 鎖定畫面、Ctrl+Alt+Del 與 UAC 提示中繼續遠端操作，且與官方 RustDesk 完全共存互不衝突。',
  },
  'win_service_other_path_tip': {
    'en': 'Service is currently registered to another path: {path}',
    'zh-cn': '当前系统服务指向其他路径：{path}',
    'zh-tw': '目前系統服務指向其他路徑：{path}',
  },
  'Background Service (macOS)': {
    'en': 'Background Service (macOS)',
    'zh-cn': '后台常驻服务 (macOS)',
    'zh-tw': '背景常駐服務 (macOS)',
  },
  'Background Service Installed (Auto-start & Menu Bar Tray)': {
    'en': 'Background Service Installed (Auto-start & Menu Bar Tray)',
    'zh-cn': '已安装系统后台服务（开机自启与菜单栏常驻）',
    'zh-tw': '已安裝系統背景服務（開機自啟與選單列常駐）',
  },
  'App-Resident Mode (Closing window keeps service running in background)': {
    'en': 'App-Resident Mode (Closing window keeps service running in background)',
    'zh-cn': '应用常驻模式（关闭窗口后保持后台服务运行，点击程序坞图标可重新打开）',
    'zh-tw': '應用常駐模式（關閉視窗後保持背景服務運作，點擊 Dock 圖示可重新開啟）',
  },
  'Install Background Service': {
    'en': 'Install Background Service',
    'zh-cn': '安装系统后台服务',
    'zh-tw': '安裝系統背景服務',
  },
  'Uninstall Background Service': {
    'en': 'Uninstall Background Service',
    'zh-cn': '卸载系统后台服务',
    'zh-tw': '解除安裝系統背景服務',
  },
  'mac_service_desc_tip': {
    'en':
        'Closing the window keeps RustDesk LAN running in the background. Installing the isolated RustDeskLAN launchd service also enables automatic background start at boot/login without conflicting with official RustDesk.',
    'zh-cn':
        '关闭窗口时 RustDesk LAN 会保持后台常驻运行；安装独立的 RustDeskLAN 系统后台服务还可实现开机/登录自动常驻，且与官方 RustDesk 完全共存互不冲突。',
    'zh-tw':
        '關閉視窗時 RustDesk LAN 會保持背景常駐運作；安裝獨立的 RustDeskLAN 系統背景服務還可實現開機/登入自動常駐，且與官方 RustDesk 完全共存互不衝突。',
  },
  'on_uac_lock_screen_tip': {
    'en':
        'If the remote Windows PC is on the Lock Screen or UAC prompt without System Service enabled, use "Request Elevation" with Administrator credentials, or enable "System Service (Lock Screen & UAC)" in Settings -> General on the remote PC.',
    'zh-cn':
        '如果远端 Windows 处于锁屏登录界面或 UAC 弹窗且未启用系统服务，可点击「请求权限提升」输入管理员凭据，或在远端电脑的「设置 → 常规」中启用「系统服务（锁屏与 UAC 控制）」。',
    'zh-tw':
        '如果遠端 Windows 處於鎖定登入畫面或 UAC 提示且未啟用系統服務，可點擊「請求權限提升」輸入系統管理員憑證，或在遠端電腦的「設定 → 一般」中啟用「系統服務（鎖定畫面與 UAC 控制）」。',
  },
  'lan_discovered_count': {
    'en': '{count} devices found',
    'zh-cn': '已发现 {count} 台设备',
    'zh-tw': '已發現 {count} 台裝置',
  },
  'lan_fallback_port_tip': {
    'en': 'Default port 21118 busy, automatically switched to port {port}',
    'zh-cn': '默认端口 21118 被占用，已自动切换至端口 {port}',
    'zh-tw': '預設連接埠 21118 被佔用，已自動切換至連接埠 {port}',
  },
  'LAN Discovery': {
    'en': 'LAN Discovery',
    'zh-cn': '局域网发现',
    'zh-tw': '區域網路探索',
  },
};

String? lookupLanTranslation(String key, String lang) {
  final entry = kLanTranslations[key];
  if (entry == null) return null;
  return entry[lang] ?? entry['en'];
}

/// Upgrade/install prompt cards are permanently suppressed in LAN portable edition.
bool shouldShowUpgradeOrInstallCard() => false;

bool _isPortInUseError(String error) {
  final lower = error.toLowerCase();
  return lower.contains('in use') ||
      lower.contains('addrinuse') ||
      lower.contains('10048') ||
      lower.contains('address already') ||
      lower.contains('占用');
}

String formatLanPortLabel(int port, String lang) {
  final template = lookupLanTranslation('lan_port_badge', lang) ?? 'Port {port}';
  return template.replaceAll('{port}', port.toString());
}

String formatLanDiscoveredCount(int count, String lang) {
  final template = lookupLanTranslation('lan_discovered_count', lang) ??
      '{count} devices found';
  return template.replaceAll('{count}', count.toString());
}

String formatLanFallbackPortTip(int port, String lang) {
  final template = lookupLanTranslation('lan_fallback_port_tip', lang) ??
      'Using port {port}';
  return template.replaceAll('{port}', port.toString());
}

/// Formats the concise left-pane LAN status line.
String formatLanLeftStatus({
  required bool stopped,
  required int statusNum,
  required int port,
  required String error,
  required String lang,
}) {
  if (stopped) {
    return lookupLanTranslation('Stopped', lang) ?? 'Stopped';
  }
  if (statusNum == 1) {
    final ready = lookupLanTranslation('LAN Ready', lang) ?? 'LAN Ready';
    final portLabel = formatLanPortLabel(port, lang);
    return '$ready · $portLabel';
  }
  if (statusNum == -1 || error.isNotEmpty) {
    if (_isPortInUseError(error)) {
      return lookupLanTranslation('Port in use', lang) ?? 'Port in use';
    }
    return lookupLanTranslation('LAN port error', lang) ?? 'LAN port error';
  }
  return lookupLanTranslation('Starting...', lang) ?? 'Starting...';
}

/// Formats the bottom status bar LAN service status line.
String formatLanBottomStatus({
  required bool stopped,
  required int statusNum,
  required String primaryIp,
  required int port,
  required String error,
  required String lang,
  String? serviceNotRunningText,
}) {
  if (stopped) {
    return serviceNotRunningText ??
        (lookupLanTranslation('Stopped', lang) ?? 'Stopped');
  }
  if (statusNum == 1) {
    final ready =
        lookupLanTranslation('LAN Direct Ready', lang) ?? 'LAN Direct Ready';
    final effectivePort = port > 0 ? port : kDefaultLanDirectPort;
    final endpoint = primaryIp.isNotEmpty
        ? '$primaryIp:$effectivePort'
        : formatLanPortLabel(effectivePort, lang);
    return '$ready · $endpoint';
  }
  if (statusNum == 0) {
    return lookupLanTranslation('Starting LAN service...', lang) ??
        'Starting LAN service...';
  }
  if (error.isNotEmpty) {
    final prefix = _isPortInUseError(error)
        ? (lookupLanTranslation('Port in use', lang) ?? 'Port in use')
        : (lookupLanTranslation('LAN port error', lang) ?? 'LAN port error');
    return '$prefix ($error)';
  }
  return lookupLanTranslation('LAN service unavailable', lang) ??
      'LAN service unavailable';
}

/// Parses a persisted `custom-fps` option string (integer or float like `"144.0"`)
/// into a clamped integer FPS value in `[kMinFps, kMaxFps]`.
int parseLanFpsOption(String? raw) {
  final parsed = double.tryParse((raw ?? '').trim());
  if (parsed == null || !parsed.isFinite) {
    return kDefaultFps.round();
  }
  return parsed.round().clamp(kMinFps.round(), kMaxFps.round());
}
