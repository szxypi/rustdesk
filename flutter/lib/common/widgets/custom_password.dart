// https://github.com/rodrigobastosv/fancy_password_field
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter_hbb/common.dart';
import 'package:get/get.dart';

/// Fast O(n) password strength estimator in [0.0, 1.0] for lag-free typing.
double estimateLanPasswordStrength(String password) {
  if (password.isEmpty) return 0.0;
  var hasLower = false;
  var hasUpper = false;
  var hasDigit = false;
  var hasSymbol = false;
  final uniqueRunes = <int>{};
  for (final rune in password.runes) {
    uniqueRunes.add(rune);
    if (rune >= 0x61 && rune <= 0x7A) {
      hasLower = true;
    } else if (rune >= 0x41 && rune <= 0x5A) {
      hasUpper = true;
    } else if (rune >= 0x30 && rune <= 0x39) {
      hasDigit = true;
    } else {
      hasSymbol = true;
    }
  }
  var pool = 0;
  if (hasLower) pool += 26;
  if (hasUpper) pool += 26;
  if (hasDigit) pool += 10;
  if (hasSymbol) pool += 32;
  if (pool == 0) pool = 10;
  final effectiveLen = math.min(password.length, uniqueRunes.length + 4);
  final entropyBits = effectiveLen * (math.log(pool) / math.ln2);
  // 0 bits -> 0.0, >= 68 bits -> 1.0 (matches Weak < 0.33, Medium < 0.67, Strong >= 0.67)
  return (entropyBits / 68.0).clamp(0.0, 1.0);
}

abstract class ValidationRule {
  String get name;
  bool validate(String value);
}

class UppercaseValidationRule extends ValidationRule {
  @override
  String get name => translate('uppercase');
  @override
  bool validate(String value) {
    return value.runes.any((int rune) {
      var character = String.fromCharCode(rune);
      return character.toUpperCase() == character &&
          character.toLowerCase() != character;
    });
  }
}

class LowercaseValidationRule extends ValidationRule {
  @override
  String get name => translate('lowercase');

  @override
  bool validate(String value) {
    return value.runes.any((int rune) {
      var character = String.fromCharCode(rune);
      return character.toLowerCase() == character &&
          character.toUpperCase() != character;
    });
  }
}

class DigitValidationRule extends ValidationRule {
  static final _digitRe = RegExp(r'[0-9]');
  @override
  String get name => translate('digit');

  @override
  bool validate(String value) {
    return value.contains(_digitRe);
  }
}

class SpecialCharacterValidationRule extends ValidationRule {
  static final _specialRe = RegExp(r'[!@#$%^&*(),.?":{}|<>]');
  @override
  String get name => translate('special character');

  @override
  bool validate(String value) {
    return value.contains(_specialRe);
  }
}

class MinCharactersValidationRule extends ValidationRule {
  final int _numberOfCharacters;
  MinCharactersValidationRule(this._numberOfCharacters);

  @override
  String get name => translate('length>=$_numberOfCharacters');

  @override
  bool validate(String value) {
    return value.length >= _numberOfCharacters;
  }
}

class PasswordStrengthIndicator extends StatelessWidget {
  final RxString password;
  final double weakMedium = 0.33;
  final double mediumStrong = 0.67;
  const PasswordStrengthIndicator({Key? key, required this.password})
      : super(key: key);

  @override
  Widget build(BuildContext context) {
    return RepaintBoundary(
      child: Obx(() {
        final value = password.value;
        final strength = estimateLanPasswordStrength(value);
        return Row(
          children: [
            Expanded(
                child: _indicator(
                    value.isEmpty ? Colors.grey : _getColor(strength))),
            Expanded(
                child: _indicator(value.isEmpty || strength < weakMedium
                    ? Colors.grey
                    : _getColor(strength))),
            Expanded(
                child: _indicator(value.isEmpty || strength < mediumStrong
                    ? Colors.grey
                    : _getColor(strength))),
            Text(value.isEmpty ? '' : translate(_getLabel(strength)))
                .marginOnly(left: value.isEmpty ? 0 : 8),
          ],
        );
      }),
    );
  }

  Widget _indicator(Color color) {
    return Container(
      height: 8,
      color: color,
    );
  }

  String _getLabel(double strength) {
    if (strength < weakMedium) {
      return 'Weak';
    } else if (strength < mediumStrong) {
      return 'Medium';
    } else {
      return 'Strong';
    }
  }

  Color _getColor(double strength) {
    if (strength < weakMedium) {
      return Colors.yellow;
    } else if (strength < mediumStrong) {
      return Colors.blue;
    } else {
      return Colors.green;
    }
  }
}
