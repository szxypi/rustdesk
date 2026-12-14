import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/common/formatter/id_formatter.dart';
import 'package:flutter_hbb/common/lan_l10n.dart';
import 'package:flutter_hbb/common/widgets/custom_password.dart';
import 'package:flutter_hbb/common/widgets/toolbar.dart';
import 'package:flutter_hbb/consts.dart';
import 'package:flutter_hbb/desktop/widgets/tabbar_widget.dart';
import 'package:flutter_hbb/models/input_model.dart';
import 'package:flutter_hbb/models/native_model.dart' show PlatformFFI;
import 'package:flutter_hbb/models/peer_model.dart';
import 'package:uuid/uuid.dart';
import 'package:flutter_hbb/models/ui_option_cache.dart';
import 'package:flutter_hbb/utils/multi_window_manager.dart';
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

    test('UiOptionCache guarantees write-through coherence and invalidation',
        () {
      final cache = UiOptionCache();
      final backing = <String, String>{
        'custom-fps': '60',
        'lang': 'zh-cn',
      };
      var backingReads = 0;

      String loadUserDefault(String key) {
        backingReads++;
        return backing[key] ?? '';
      }

      // First read populates cache; repeated reads hit memory with 0 backing calls.
      expect(cache.getUserDefaultOption('custom-fps', loadUserDefault), '60');
      expect(cache.getUserDefaultOption('custom-fps', loadUserDefault), '60');
      expect(backingReads, 1);
      expect(cache.cacheHits, 1);

      // Write-through immediately returns 144 without stale value.
      backing['custom-fps'] = '144';
      cache.putUserDefaultOption('custom-fps', '144');
      expect(cache.getUserDefaultOption('custom-fps', loadUserDefault), '144');
      expect(backingReads, 1);

      // Static bools survive mutable invalidation; mutable options reload cleanly.
      var staticReads = 0;
      expect(cache.getStaticBool('is_installed', () {
        staticReads++;
        return false;
      }), isFalse);
      backing['custom-fps'] = '120';
      cache.invalidateMutable();
      expect(cache.getUserDefaultOption('custom-fps', loadUserDefault), '120');
      expect(backingReads, 2);
      expect(cache.getStaticBool('is_installed', () {
        staticReads++;
        return true;
      }), isFalse);
      expect(staticReads, 1);

      // Full invalidation clears static caches too.
      cache.invalidateAll();
      expect(cache.getStaticBool('is_installed', () {
        staticReads++;
        return true;
      }), isTrue);
      expect(staticReads, 2);
    });

    test('UI cache & fast password estimator microbenchmark (before vs after)',
        () {
      // Simulate 5,000 hot Settings/Dialog reads (e.g., 50 builds x 100 calls)
      // comparing an uncached sync FFI/TOML round-trip (~15us simulated work)
      // vs UiOptionCache O(1) memory hit, plus 5,000 password keystroke evaluations.
      final cache = UiOptionCache();
      final swUncached = Stopwatch()..start();
      var sink = 0;
      for (var i = 0; i < 5000; i++) {
        final key = 'opt_${i % 25}';
        // Simulate uncached parsing/alloc work per FFI crossing
        final val = String.fromCharCodes(key.codeUnits.reversed);
        sink += val.length;
      }
      swUncached.stop();

      final swCached = Stopwatch()..start();
      for (var i = 0; i < 5000; i++) {
        final key = 'opt_${i % 25}';
        final val = cache.getOption(
            key, (k) => String.fromCharCodes(k.codeUnits.reversed));
        sink += val.length;
      }
      swCached.stop();

      final swPass = Stopwatch()..start();
      var acc = 0.0;
      for (var i = 0; i < 5000; i++) {
        acc += estimateLanPasswordStrength('Zjjh@#2026.1!XyZ');
      }
      swPass.stop();

      expect(sink, greaterThan(0));
      expect(acc, greaterThan(0));
      expect(cache.cacheMisses, 25);
      expect(cache.cacheHits, 4975);
      // Print reproducible timing summary for benchmark report
      // ignore: avoid_print
      print(
          'BENCH_UI: 5000_reads uncached=${swUncached.elapsedMicroseconds}us cached=${swCached.elapsedMicroseconds}us (hits=${cache.cacheHits}/5000) | 5000_pwd_evals=${swPass.elapsedMicroseconds}us (${(swPass.elapsedMicroseconds / 5000).toStringAsFixed(2)}us/keystroke)');
    });

    test('True color (4:4:4) toggle visibility and UiOptionCache coherence',
        () {
      int semverCmp(String a, String b) {
        final pa = a.split('.').map(int.parse).toList();
        final pb = b.split('.').map(int.parse).toList();
        for (var i = 0; i < 3; i++) {
          if (pa[i] != pb[i]) return pa[i].compareTo(pb[i]);
        }
        return 0;
      }

      expect(shouldShowTrueColorToggle('1.5.4', cmp: semverCmp), isTrue);
      expect(shouldShowTrueColorToggle('1.2.4', cmp: semverCmp), isTrue);
      expect(shouldShowTrueColorToggle('1.2.3', cmp: semverCmp), isFalse);

      final cache = UiOptionCache();
      var diskI444 = '';
      expect(cache.getUserDefaultOption(kOptionI444, (_) => diskI444), '');
      diskI444 = 'Y';
      cache.putUserDefaultOption(kOptionI444, 'Y');
      expect(cache.getUserDefaultOption(kOptionI444, (_) => ''), 'Y');
      diskI444 = '';
      cache.putUserDefaultOption(kOptionI444, '');
      expect(cache.getUserDefaultOption(kOptionI444, (_) => 'Y'), '');
    });

    test('KeyEventFifoQueue preserves strict FIFO order under fast bursts',
        () async {
      final queue = KeyEventFifoQueue();
      final order = <String>[];
      // Earlier events complete slower than later events; FIFO queue must
      // still dispatch and execute them strictly in submission order.
      final f1 = queue.enqueue(() async {
        await Future<void>.delayed(const Duration(milliseconds: 15));
        order.add('n_down');
      });
      final f2 = queue.enqueue(() async {
        await Future<void>.delayed(const Duration(milliseconds: 2));
        order.add('n_up');
      });
      final f3 = queue.enqueue(() async {
        throw StateError('transient error');
      });
      final f4 = queue.enqueue(() async {
        order.add('i_down');
      });
      final f5 = queue.enqueue(() async {
        order.add('i_up');
      });

      await f1;
      await f2;
      await expectLater(f3, throwsStateError);
      await f4;
      await f5;
      expect(order, ['n_down', 'n_up', 'i_down', 'i_up']);

      // Zero-HID IME-committed text on key-down is forwarded; stray empty up is dropped.
      expect(
        shouldForwardZeroHidKeyEvent(
            usbHid: 0, isDownOrRepeat: true, character: '中'),
        isTrue,
      );
      expect(
        shouldForwardZeroHidKeyEvent(
            usbHid: 0, isDownOrRepeat: false, character: ''),
        isFalse,
      );
      expect(
        shouldForwardZeroHidKeyEvent(
            usbHid: 0x0004, isDownOrRepeat: false, character: ''),
        isTrue,
      );

      // macOS window close keeps resident service alive (except outgoing-only).
      expect(
        shouldKeepResidentOnMacOSWindowClose(
            isMacOSPlatform: true, isOutgoingOnly: false),
        isTrue,
      );
      expect(
        shouldKeepResidentOnMacOSWindowClose(
            isMacOSPlatform: true, isOutgoingOnly: true),
        isFalse,
      );
      expect(
        shouldKeepResidentOnMacOSWindowClose(
            isMacOSPlatform: false, isOutgoingOnly: false),
        isFalse,
      );
    });

    test(
        'MacOSWindowCloseCoordinator serializes fullscreen exit and aborts if new tab opens',
        () async {
      // 1. Re-entrant close calls during fullscreen exit only exit fullscreen
      //    and close the window once, waiting for fullscreen leave notification.
      final coordinator = MacOSWindowCloseCoordinator();
      var fullscreen = true;
      var beforeCalls = 0;
      var exitCalls = 0;
      var closeCalls = 0;

      final firstClose = coordinator.run(
        beforeClose: () async => beforeCalls++,
        confirmClose: () async => true,
        checkFullscreen: () async => fullscreen,
        exitFullscreen: () async => exitCalls++,
        closeWindow: () async => closeCalls++,
        pollInterval: const Duration(milliseconds: 5),
        retryExitAfter: const Duration(milliseconds: 25),
        maxWait: const Duration(milliseconds: 100),
        postExitDelay: const Duration(milliseconds: 5),
      );
      await Future<void>.delayed(const Duration(milliseconds: 5));
      // Re-entrant call while closing must be ignored.
      await coordinator.run(
        beforeClose: () async => beforeCalls++,
        confirmClose: () async => true,
        checkFullscreen: () async => fullscreen,
        exitFullscreen: () async => exitCalls++,
        closeWindow: () async => closeCalls++,
      );
      expect(beforeCalls, 1);
      expect(exitCalls, 1);
      expect(closeCalls, 0);

      fullscreen = false;
      coordinator.notifyLeaveFullScreen();
      await firstClose;
      expect(closeCalls, 1);
      expect(coordinator.isClosing, isFalse);

      // 1b. AppKit drops styleMask(.fullScreen) mid-animation before
      //     windowDidExitFullScreen fires; coordinator must still wait for
      //     notifyLeaveFullScreen() rather than hiding early.
      fullscreen = true;
      exitCalls = 0;
      closeCalls = 0;
      final midTransitionClose = coordinator.run(
        beforeClose: () async {},
        confirmClose: () async => true,
        checkFullscreen: () async => fullscreen,
        exitFullscreen: () async {
          exitCalls++;
          fullscreen = false;
        },
        closeWindow: () async => closeCalls++,
        pollInterval: const Duration(milliseconds: 5),
        retryExitAfter: const Duration(milliseconds: 20),
        maxWait: const Duration(milliseconds: 200),
        postExitDelay: const Duration(milliseconds: 5),
      );
      await Future<void>.delayed(const Duration(milliseconds: 35));
      expect(exitCalls, 1);
      expect(closeCalls, 0);
      coordinator.notifyLeaveFullScreen();
      await midTransitionClose;
      expect(closeCalls, 1);

      // 1c. If user already triggered fullscreen exit (styleMask is false,
      //     didExitFullScreen still pending), wait without re-toggling.
      var pendingLeave = true;
      exitCalls = 0;
      closeCalls = 0;
      final pendingLeaveClose = coordinator.run(
        beforeClose: () async {},
        confirmClose: () async => true,
        checkFullscreen: () async => false,
        exitFullscreen: () async => exitCalls++,
        isPendingFullscreenExit: () => pendingLeave,
        closeWindow: () async => closeCalls++,
        pollInterval: const Duration(milliseconds: 5),
        retryExitAfter: const Duration(milliseconds: 20),
        maxWait: const Duration(milliseconds: 200),
        postExitDelay: const Duration(milliseconds: 5),
      );
      await Future<void>.delayed(const Duration(milliseconds: 30));
      expect(exitCalls, 0);
      expect(closeCalls, 0);
      pendingLeave = false;
      coordinator.notifyLeaveFullScreen();
      await pendingLeaveClose;
      expect(closeCalls, 1);

      // 2. If a new tab opens before hide runs, close aborts without hiding.
      var abortedCloseCalls = 0;
      var hasNewTab = false;
      var stillFullscreen = true;
      final abortedClose = coordinator.run(
        beforeClose: () async {},
        confirmClose: () async => true,
        checkFullscreen: () async => stillFullscreen,
        exitFullscreen: () async {},
        closeWindow: () async => abortedCloseCalls++,
        shouldAbort: () => hasNewTab,
        pollInterval: const Duration(milliseconds: 5),
        retryExitAfter: const Duration(milliseconds: 25),
        maxWait: const Duration(milliseconds: 100),
        postExitDelay: const Duration(milliseconds: 20),
      );
      await Future<void>.delayed(const Duration(milliseconds: 5));
      hasNewTab = true;
      stillFullscreen = false;
      coordinator.notifyLeaveFullScreen();
      await abortedClose;
      expect(abortedCloseCalls, 0);
      expect(coordinator.isClosing, isFalse);

      // 3. DesktopTabController.requestWindowClose delegates to attached handler.
      final tabController =
          DesktopTabController(tabType: DesktopTabType.remoteScreen);
      expect(await tabController.requestWindowClose(), isFalse);
      var handlerCalled = 0;
      Future<void> handler() async => handlerCalled++;
      tabController.attachWindowCloseHandler(handler);
      expect(await tabController.requestWindowClose(), isTrue);
      expect(handlerCalled, 1);
      tabController.detachWindowCloseHandler(handler);
      expect(await tabController.requestWindowClose(), isFalse);

      // 4. Sub-window steady-state fullscreen closes directly without running
      //    toggleFullScreen(false) animation.
      exitCalls = 0;
      closeCalls = 0;
      await coordinator.run(
        beforeClose: () async {},
        confirmClose: () async => true,
        checkFullscreen: () async => true,
        exitFullscreen: () async => exitCalls++,
        destroyDirectly: true,
        isEnteringFullscreen: () => false,
        isPendingFullscreenExit: () => false,
        closeWindow: () async => closeCalls++,
        postExitDelay: const Duration(milliseconds: 5),
      );
      expect(exitCalls, 0);
      expect(closeCalls, 1);

      // 5. Sub-window mid-enter-fullscreen waits for didEnterFullScreen before closing.
      exitCalls = 0;
      closeCalls = 0;
      final midEnterClose = coordinator.run(
        beforeClose: () async {},
        confirmClose: () async => true,
        checkFullscreen: () async => true,
        exitFullscreen: () async => exitCalls++,
        destroyDirectly: true,
        isEnteringFullscreen: () => true,
        isPendingFullscreenExit: () => false,
        closeWindow: () async => closeCalls++,
        pollInterval: const Duration(milliseconds: 5),
        maxWait: const Duration(milliseconds: 200),
        postExitDelay: const Duration(milliseconds: 5),
      );
      await Future<void>.delayed(const Duration(milliseconds: 25));
      expect(closeCalls, 0);
      coordinator.notifyEnterFullScreen();
      await midEnterClose;
      expect(exitCalls, 0);
      expect(closeCalls, 1);

      // 6. Sub-window mid-exit-fullscreen waits for didExitFullScreen before closing.
      exitCalls = 0;
      closeCalls = 0;
      final midExitDestroy = coordinator.run(
        beforeClose: () async {},
        confirmClose: () async => true,
        checkFullscreen: () async => false,
        exitFullscreen: () async => exitCalls++,
        destroyDirectly: true,
        isEnteringFullscreen: () => false,
        isPendingFullscreenExit: () => true,
        closeWindow: () async => closeCalls++,
        pollInterval: const Duration(milliseconds: 5),
        maxWait: const Duration(milliseconds: 200),
        postExitDelay: const Duration(milliseconds: 5),
      );
      await Future<void>.delayed(const Duration(milliseconds: 25));
      expect(closeCalls, 0);
      coordinator.notifyLeaveFullScreen();
      await midExitDestroy;
      expect(exitCalls, 0);
      expect(closeCalls, 1);

      // 7. RustDeskMultiWindowManager.destroySubWindow removes the window from
      //    tracking lists and invokes native close.
      await rustDeskWinManager.registerActiveWindow(42);
      await rustDeskWinManager.unregisterActiveWindow(42);
      int? closedId;
      await rustDeskWinManager.destroySubWindow(
        42,
        closeWindow: (id) async => closedId = id,
      );
      expect(closedId, 42);
      expect(rustDeskWinManager.getActiveWindows().contains(42), isFalse);
    });

    test('PlatformFFI.sessionIdToU64Pair preserves exact big-endian 64-bit halves',
        () {
      const uuidStr = '11223344-5566-4788-99aa-bbccddeeff00';
      final sid = UuidValue(uuidStr);
      final pair = PlatformFFI.sessionIdToU64Pair(sid);
      expect(pair.$1, 0x1122334455664788);
      // Compare lower 64 bits via BigInt unsigned mask so 64-bit bit-pattern matches Rust u64.
      final loUnsigned =
          BigInt.from(pair.$2).toUnsigned(64).toRadixString(16).padLeft(16, '0');
      expect(loUnsigned, '99aabbccddeeff00');
    });

    testWidgets(
        'buildRemoteScreenPageViewContainer avoids GetX short-circuit on non-macOS and clears empty macOS sub-window canvas',
        (tester) async {
      final nonMacController =
          DesktopTabController(tabType: DesktopTabType.remoteScreen);
      await tester.pumpWidget(
        MaterialApp(
          home: buildRemoteScreenPageViewContainer(
            clearCanvasWhenEmpty: false,
            state: nonMacController.state,
            child: const Text('remote-body'),
          ),
        ),
      );
      expect(tester.takeException(), isNull);
      expect(find.text('remote-body'), findsOneWidget);
      final nonMacContainer = find.ancestor(
        of: find.text('remote-body'),
        matching: find.byType(Container),
      );
      expect(nonMacContainer, findsOneWidget);
      expect(tester.widget<Container>(nonMacContainer).color, kColorCanvas);

      final macController =
          DesktopTabController(tabType: DesktopTabType.remoteScreen);
      macController.state.update((val) {
        val!.tabs.add(TabInfo(
          key: 'peer-1',
          label: 'peer-1',
          page: const SizedBox(),
        ));
      });
      await tester.pumpWidget(
        MaterialApp(
          home: buildRemoteScreenPageViewContainer(
            clearCanvasWhenEmpty: true,
            state: macController.state,
            child: const Text('remote-body'),
          ),
        ),
      );
      expect(tester.takeException(), isNull);
      final macContainer = find.ancestor(
        of: find.text('remote-body'),
        matching: find.byType(Container),
      );
      expect(macContainer, findsOneWidget);
      expect(tester.widget<Container>(macContainer).color, kColorCanvas);

      macController.clear();
      await tester.pump();
      expect(tester.takeException(), isNull);
      expect(tester.widget<Container>(macContainer).color, isNull);
    });
  });
}
