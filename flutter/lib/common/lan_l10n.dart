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
