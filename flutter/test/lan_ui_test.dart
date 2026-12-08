import 'package:flutter/services.dart';
import 'package:flutter_hbb/common/formatter/id_formatter.dart';
import 'package:flutter_hbb/common/lan_l10n.dart';
import 'package:flutter_hbb/common/widgets/custom_password.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/models/peer_model.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('LAN Peer model', () {
    test('parses LAN ip, port, mac, online and last_seen_ms from json', () {
      final peer = Peer.fromJson({
        'id': '123456789',
        'ip': '192.168.1.42',
        'port': '21118',
        'mac': 'aa:bb:cc:dd:ee:ff',
        'username': 'alice',
        'hostname': 'workstation',
        'platform': 'Linux',
        'online': 'true',
        'last_seen_ms': '1700000000000',
      });

      expect(peer.ip, '192.168.1.42');
      expect(peer.port, 21118);
      expect(peer.mac, 'aa:bb:cc:dd:ee:ff');
      expect(peer.online, isTrue);
      expect(peer.lastSeenMs, 1700000000000);
      expect(peer.lanConnectTarget, '192.168.1.42');
      expect(peer.displayAddress, '192.168.1.42');
    });

    test('includes custom port in lanConnectTarget for IPv4 and IPv6', () {
      final ipv4Peer = Peer.fromJson({
        'id': '111',
        'ip': '10.0.0.5',
        'port': '22118',
        'online': true,
      });
      expect(ipv4Peer.lanConnectTarget, '10.0.0.5:22118');

      final ipv6Peer = Peer.fromJson({
        'id': '222',
        'ip': 'fe80::1',
        'port': '22118',
        'online': true,
      });
      expect(ipv6Peer.lanConnectTarget, '[fe80::1]:22118');

      final idOnlyPeer = Peer.fromJson({
        'id': '192.168.1.99',
      });
      expect(idOnlyPeer.lanConnectTarget, '192.168.1.99');
    });

    test('Peer.copy preserves LAN fields and online status', () {
      final orig = Peer.fromJson({
        'id': '999',
        'ip': '192.168.50.10',
        'port': '21120',
        'mac': '11:22:33:44:55:66',
        'hostname': 'lab-pc',
        'online': 'true',
        'last_seen_ms': '42',
      });
      final copied = Peer.copy(orig);
      expect(copied.ip, orig.ip);
      expect(copied.port, orig.port);
      expect(copied.mac, orig.mac);
      expect(copied.online, isTrue);
      expect(copied.lastSeenMs, 42);
      expect(copied.equal(orig), isTrue);
    });
  });

  group('LAN FPS constants & ID formatter', () {
    test('high-FPS LAN constants match 60 default and 144 ceiling', () {
      expect(kDefaultFps, 60);
      expect(kMaxFps, 144);
      expect(kLanFpsPresets, [30, 60, 90, 120, 144]);
      expect(kDefaultLanDirectPort, 21118);
    });

    test('IDTextInputFormatter preserves LAN IP, IP:port, and hostnames', () {
      final formatter = IDTextInputFormatter();
      for (final target in [
        '192.168.1.100',
        '192.168.1.100:21118',
        'workstation.local',
        'dev-box:21120',
      ]) {
        final formatted = formatter.formatEditUpdate(
          TextEditingValue.empty,
          TextEditingValue(
            text: target,
            selection: TextSelection.collapsed(offset: target.length),
          ),
        );
        expect(formatted.text, target);
      }
    });
  });

  group('LAN l10n, upgrade suppression & status formatting', () {
    test('every LAN translation key provides non-empty zh-cn, zh-tw and en',
        () {
      expect(kLanTranslations, isNotEmpty);
      final cjkRegex = RegExp(r'[\u4e00-\u9fff]');
      for (final entry in kLanTranslations.entries) {
        final zhCn = entry.value['zh-cn'] ?? '';
        final zhTw = entry.value['zh-tw'] ?? '';
        final en = entry.value['en'] ?? '';
        expect(en.trim(), isNotEmpty, reason: 'Missing en for ${entry.key}');
        expect(zhCn.trim(), isNotEmpty,
            reason: 'Missing zh-cn for ${entry.key}');
        expect(zhTw.trim(), isNotEmpty,
            reason: 'Missing zh-tw for ${entry.key}');
        expect(cjkRegex.hasMatch(zhCn), isTrue,
            reason: 'zh-cn must contain Chinese characters for ${entry.key}');
        expect(cjkRegex.hasMatch(zhTw), isTrue,
            reason: 'zh-tw must contain Chinese characters for ${entry.key}');
      }
    });

    test('resolveLanLang handles saved options and OS locales', () {
      expect(resolveLanLang('zh-cn', 'en_US'), 'zh-cn');
      expect(resolveLanLang('cn', 'en_US'), 'zh-cn');
      expect(resolveLanLang('zh-tw', 'zh_CN'), 'zh-tw');
      expect(resolveLanLang('en', 'zh_CN'), 'en');
      expect(resolveLanLang('', 'zh_CN'), 'zh-cn');
      expect(resolveLanLang('', 'zh_Hans_CN'), 'zh-cn');
      expect(resolveLanLang('', 'zh_TW'), 'zh-tw');
      expect(resolveLanLang('', 'zh_HK'), 'zh-tw');
      expect(resolveLanLang('', 'en_US'), 'en');
    });

    test('upgrade/install prompt card is permanently suppressed', () {
      expect(shouldShowUpgradeOrInstallCard(), isFalse);
    });

    test('formats left-pane and bottom-bar statuses across all states', () {
      // Ready with default port (zh-cn)
      expect(
        formatLanLeftStatus(
          stopped: false,
          statusNum: 1,
          port: 21118,
          error: '',
          lang: 'zh-cn',
        ),
        '局域网就绪 · 端口 21118',
      );
      expect(
        formatLanBottomStatus(
          stopped: false,
          statusNum: 1,
          primaryIp: '192.168.82.12',
          port: 21118,
          error: '',
          lang: 'zh-cn',
        ),
        '局域网直连就绪 · 192.168.82.12:21118',
      );

      // Ready with fallback port (en)
      expect(
        formatLanLeftStatus(
          stopped: false,
          statusNum: 1,
          port: 21128,
          error: '',
          lang: 'en',
        ),
        'LAN Ready · Port 21128',
      );
      expect(
        formatLanBottomStatus(
          stopped: false,
          statusNum: 1,
          primaryIp: '192.168.82.12',
          port: 21128,
          error: '',
          lang: 'en',
        ),
        'LAN Direct Ready · 192.168.82.12:21128',
      );

      // Starting
      expect(
        formatLanLeftStatus(
          stopped: false,
          statusNum: 0,
          port: 21118,
          error: '',
          lang: 'zh-cn',
        ),
        '启动中...',
      );
      expect(
        formatLanBottomStatus(
          stopped: false,
          statusNum: 0,
          primaryIp: '192.168.82.12',
          port: 21118,
          error: '',
          lang: 'zh-cn',
        ),
        '正在启动局域网服务...',
      );

      // Stopped
      expect(
        formatLanLeftStatus(
          stopped: true,
          statusNum: -1,
          port: 21118,
          error: '',
          lang: 'zh-cn',
        ),
        '已停止',
      );
      expect(
        formatLanBottomStatus(
          stopped: true,
          statusNum: -1,
          primaryIp: '192.168.82.12',
          port: 21118,
          error: '',
          lang: 'zh-cn',
          serviceNotRunningText: '服务未运行',
        ),
        '服务未运行',
      );

      // Port in use error
      expect(
        formatLanLeftStatus(
          stopped: false,
          statusNum: -1,
          port: 21118,
          error: 'Address already in use (os error 10048)',
          lang: 'zh-cn',
        ),
        '端口被占用',
      );
      expect(
        formatLanBottomStatus(
          stopped: false,
          statusNum: -1,
          primaryIp: '192.168.82.12',
          port: 21118,
          error: 'Address already in use',
          lang: 'zh-cn',
        ),
        '端口被占用 (Address already in use)',
      );

      // Generic error
      expect(
        formatLanBottomStatus(
          stopped: false,
          statusNum: -1,
          primaryIp: '',
          port: 21118,
          error: '',
          lang: 'zh-cn',
        ),
        '局域网服务不可用',
      );

      // Discovered count & fallback tip
      expect(formatLanDiscoveredCount(3, 'zh-cn'), '已发现 3 台设备');
      expect(formatLanDiscoveredCount(3, 'en'), '3 devices found');
      expect(
        formatLanFallbackPortTip(21128, 'zh-cn'),
        '默认端口 21118 被占用，已自动切换至端口 21128',
      );
    });

    test('parseLanFpsOption round-trips 144 FPS integers and float strings',
        () {
      expect(parseLanFpsOption('144'), 144);
      expect(parseLanFpsOption('144.0'), 144);
      expect(parseLanFpsOption('120'), 120);
      expect(parseLanFpsOption('90'), 90);
      expect(parseLanFpsOption('60'), 60);
      expect(parseLanFpsOption('30'), 30);
      expect(parseLanFpsOption(''), 60);
      expect(parseLanFpsOption(null), 60);
      expect(parseLanFpsOption('invalid'), 60);
      expect(parseLanFpsOption('240'), 144);
      expect(parseLanFpsOption('0'), kMinFps.round());
    });

    test('fast O(n) password strength estimator grades weak/medium/strong', () {
      expect(estimateLanPasswordStrength(''), 0.0);
      final weak = estimateLanPasswordStrength('abc');
      final medium = estimateLanPasswordStrength('Abcd1234');
      final strong = estimateLanPasswordStrength('Zjjh@#2026.1!XyZ');
      expect(weak, lessThan(0.33));
      expect(medium, greaterThanOrEqualTo(0.33));
      expect(strong, greaterThanOrEqualTo(0.67));
      expect(strong, greaterThan(medium));
      expect(medium, greaterThan(weak));
    });
  });
}
