import 'package:flutter/services.dart';
import 'package:flutter_hbb/common/formatter/id_formatter.dart';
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
}
