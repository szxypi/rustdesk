/// Coherent in-memory read-through cache for synchronous desktop FFI options.
///
/// Eliminates repeated Dart -> Rust FFI crossings, C-string allocations, and
/// mutex/config lookups during widget builds while guaranteeing immediate
/// write-through coherence on local mutations and full invalidation on window
/// reload or external option sync.
class UiOptionCache {
  final Map<String, String> _options = <String, String>{};
  final Map<String, String> _localOptions = <String, String>{};
  final Map<String, String> _userDefaultOptions = <String, String>{};
  final Map<String, String> _flutterOptions = <String, String>{};
  final Map<String, bool> _fixedOptions = <String, bool>{};
  final Map<String, String> _builtinOptions = <String, String>{};
  final Map<String, bool> _staticBools = <String, bool>{};
  int? _maxEncryptLen;
  String? _supportedPrivacyModeImpls;

  int cacheHits = 0;
  int cacheMisses = 0;

  String getOption(String key, String Function(String key) loader) {
    final hit = _options[key];
    if (hit != null) {
      cacheHits++;
      return hit;
    }
    cacheMisses++;
    final value = loader(key);
    _options[key] = value;
    return value;
  }

  void putOption(String key, String value) {
    _options[key] = value;
  }

  void invalidateOptions() {
    _options.clear();
  }

  String getLocalOption(String key, String Function(String key) loader) {
    final hit = _localOptions[key];
    if (hit != null) {
      cacheHits++;
      return hit;
    }
    cacheMisses++;
    final value = loader(key);
    _localOptions[key] = value;
    return value;
  }

  void putLocalOption(String key, String value) {
    _localOptions[key] = value;
  }

  String getUserDefaultOption(String key, String Function(String key) loader) {
    final hit = _userDefaultOptions[key];
    if (hit != null) {
      cacheHits++;
      return hit;
    }
    cacheMisses++;
    final value = loader(key);
    _userDefaultOptions[key] = value;
    return value;
  }

  void putUserDefaultOption(String key, String value) {
    _userDefaultOptions[key] = value;
  }

  String getFlutterOption(String key, String Function(String key) loader) {
    final hit = _flutterOptions[key];
    if (hit != null) {
      cacheHits++;
      return hit;
    }
    cacheMisses++;
    final value = loader(key);
    _flutterOptions[key] = value;
    return value;
  }

  void putFlutterOption(String key, String value) {
    _flutterOptions[key] = value;
  }

  bool isOptionFixed(String key, bool Function(String key) loader) {
    final hit = _fixedOptions[key];
    if (hit != null) {
      cacheHits++;
      return hit;
    }
    cacheMisses++;
    final value = loader(key);
    _fixedOptions[key] = value;
    return value;
  }

  String getBuiltinOption(String key, String Function(String key) loader) {
    final hit = _builtinOptions[key];
    if (hit != null) {
      cacheHits++;
      return hit;
    }
    cacheMisses++;
    final value = loader(key);
    _builtinOptions[key] = value;
    return value;
  }

  bool getStaticBool(String key, bool Function() loader) {
    final hit = _staticBools[key];
    if (hit != null) {
      cacheHits++;
      return hit;
    }
    cacheMisses++;
    final value = loader();
    _staticBools[key] = value;
    return value;
  }

  int getMaxEncryptLen(int Function() loader) {
    if (_maxEncryptLen != null) {
      cacheHits++;
      return _maxEncryptLen!;
    }
    cacheMisses++;
    final value = loader();
    _maxEncryptLen = value;
    return value;
  }

  String getSupportedPrivacyModeImpls(String Function() loader) {
    if (_supportedPrivacyModeImpls != null) {
      cacheHits++;
      return _supportedPrivacyModeImpls!;
    }
    cacheMisses++;
    final value = loader();
    _supportedPrivacyModeImpls = value;
    return value;
  }

  /// Clears all runtime-mutable option caches while keeping immutable
  /// process-lifetime metadata (`is_installed`, builtin options, fixed flags).
  void invalidateMutable() {
    _options.clear();
    _localOptions.clear();
    _userDefaultOptions.clear();
    _flutterOptions.clear();
  }

  /// Clears every cached entry (used on re-initialization or test swap).
  void invalidateAll() {
    invalidateMutable();
    _fixedOptions.clear();
    _builtinOptions.clear();
    _staticBools.clear();
    _maxEncryptLen = null;
    _supportedPrivacyModeImpls = null;
  }
}
