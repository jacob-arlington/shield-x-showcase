# SHIELD-X Technical Architecture v2.0
## Shared-Hosting-First WordPress Security Platform
## Date: June 2026 | Target: PHP 7.4+ Shared Hosting, <5ms TTFB, <50MB RAM

---

## Table of Contents

1. [Design Philosophy: Shared-Hosting-First](#1-design-philosophy-shared-hosting-first)
2. [Environment Tiers](#2-environment-tiers)
3. [System Architecture](#3-system-architecture)
4. [Module Breakdown (Tier-Mapped)](#4-module-breakdown-tier-mapped)
5. [Data Flow & Execution Model](#5-data-flow--execution-model)
6. [Security Model](#6-security-model)
7. [AI/ML Architecture (Pure PHP)](#7-aiml-architecture-pure-php)
8. [API & Integration Layer](#8-api--integration-layer)
9. [Database Schema (Shared-Hosting Optimized)](#9-database-schema-shared-hosting-optimized)
10. [Performance & Scalability](#10-performance--scalability)
11. [Deployment & Distribution](#11-deployment--distribution)
12. [Development Roadmap](#12-development-roadmap)
13. [Risk & Mitigation](#13-risk--mitigation)

---

## 1. Design Philosophy: Shared-Hosting-First

### 1.1 Core Constraint: The Lowest Common Denominator

Every feature must work on a standard cPanel/shared hosting account with:
- PHP 7.4+ (no extensions beyond what cPanel provides)
- 256-512MB PHP memory_limit (typically 64-128MB default, user-adjustable via cPanel)
- 30-60 second max_execution_time (default 30s)
- No shell access, no systemd, no cron jobs (except WP-Cron)
- No Redis, no Memcached, no APCu (not guaranteed)
- MySQL 5.7+ with InnoDB (shared database server, limited connections)
- No FFI, no custom PECL extensions, no Swoole/RoadRunner
- No mod_security, no nginx config access
- No write access to php.ini (only via .user.ini or cPanel MultiPHP INI Editor)

### 1.2 Tiered Capability Model

```
+-------------------------------------------------------------+
|                    CAPABILITY TIERS                          |
|                                                              |
|  TIER 1: SHARED HOSTING (Baseline - 100% of features)       |
|  +-- Pure PHP 7.4+, zero extensions                        |
|  +-- File-based state (no Redis/APCu dependency)          |
|  +-- WP-Cron for async (with external ping fallback)        |
|  +-- DB-based rate limiting (with file-based caching)      |
|  +-- Scheduled scanning (not real-time daemon)             |
|                                                              |
|  TIER 2: VPS / MANAGED HOSTING (Enhanced - detected at runtime)
|  +-- APCu / Object Cache for state                         |
|  +-- System crontab for reliable scheduling                |
|  +-- Redis for distributed rate limiting                     |
|  +-- inotify for file monitoring (if available)              |
|  +-- uopz/runkit7 if installed (rare, not required)        |
|                                                              |
|  TIER 3: DEDICATED / ENTERPRISE (Maximum - opt-in extensions)
|  +-- Native Zend extension (optional .so binary)           |
|  +-- Swoole/RoadRunner persistent workers                  |
|  +-- Real-time WebSocket streaming                           |
|  +-- Edge WAF rule sync                                      |
|  +-- Local ONNX inference (FFI + library)                    |
|                                                              |
|  RULE: Every feature MUST work on Tier 1. Higher tiers are   |
|        performance enhancers, not feature enablers.         |
+-------------------------------------------------------------+
```

### 1.3 Fallback-First Design

For every capability, define the fallback chain:

| Primary | Tier 2 Fallback | Tier 1 Fallback |
|---------|----------------|-----------------|
| Redis cache | APCu | File-based cache in /wp-content/uploads/.shieldx/cache/ |
| inotify FIM | wp_filesystem hooks | Scheduled scan every 15 min |
| uopz RASP | auto_prepend_file | disable_functions audit + file change detection |
| ONNX inference | Cloud API | Classical ML (decision trees in pure PHP) |
| System cron | External ping service | WP-Cron with traffic-based trigger |
| WebSocket | Server-Sent Events | Long-polling AJAX |

---

## 2. Environment Tiers

### 2.1 Runtime Detection

```php
class EnvironmentDetector {
    public function detect(): EnvironmentTier {
        $tier = new EnvironmentTier();

        // Tier 3 checks
        $tier->hasNativeExtension = extension_loaded('shieldx_native');
        $tier->hasSwoole = extension_loaded('swoole');
        $tier->hasFFI = function_exists('ffi_load') && ini_get('ffi.enable') === 'preload';

        // Tier 2 checks
        $tier->hasAPCu = function_exists('apcu_fetch');
        $tier->hasRedis = class_exists('Redis') && $this->testRedisConnection();
        $tier->hasINotify = function_exists('inotify_init');
        $tier->hasUopz = function_exists('uopz_set_return');
        $tier->hasSystemCron = $this->canWriteCrontab();
        $tier->hasAutoPrepend = $this->canSetAutoPrependFile();

        // Tier 1 baseline
        $tier->phpVersion = PHP_VERSION;
        $tier->memoryLimit = $this->parseMemoryLimit(ini_get('memory_limit'));
        $tier->maxExecutionTime = (int) ini_get('max_execution_time');
        $tier->hasWriteAccess = is_writable(WP_CONTENT_DIR);
        $tier->dbType = $this->detectDatabaseType();

        return $tier;
    }

    public function getCapability(string $feature): string {
        $tier = $this->detect();

        return match($feature) {
            'rasp_deep' => $tier->hasNativeExtension ? 'native' 
                          : ($tier->hasUopz ? 'uopz_limited' : 'heuristic'),
            'ai_inference' => $tier->hasFFI ? 'onnx_local' 
                             : 'classical_php',
            'file_monitor' => $tier->hasINotify ? 'realtime' 
                              : 'scheduled',
            'rate_limit' => $tier->hasRedis ? 'redis' 
                           : ($tier->hasAPCu ? 'apcu' : 'file_db'),
            'cron' => $tier->hasSystemCron ? 'system' 
                     : 'wp_cron_with_ping',
            default => 'baseline',
        };
    }
}
```

---

## 3. System Architecture

### 3.1 High-Level Architecture (Shared-Hosting Compatible)

```
+-------------------------------------------------------------+
|                    SHARED HOSTING STACK                      |
|  +-------------------------------------------------------+  |
|  |  APACHE / NGINX (User cannot modify config)           |  |
|  |  +-- .htaccess rules (if mod_rewrite available)       |  |
|  |  +-- php.ini via .user.ini (limited, if allowed)      |  |
|  +-------------------------------------------------------+  |
|                            |                                 |
|  +-------------------------------------------------------+  |
|  |  OPTIONAL PRIVATE ADD-ON: Recovery early WAF          |  |
|  |  +-- early-waf.php via explicit host PHP config       |  |
|  |  +-- Emits heartbeat for Pulse verification           |  |
|  +-------------------------------------------------------+  |
|                            |                                 |
|  +-------------------------------------------------------+  |
|  |  OPTIONAL PRIVATE ADD-ON: Recovery MU bridge          |  |
|  |  +-- Created only by Recovery installer               |  |
|  |  +-- Exposes boot/vault state for disaster recovery   |  |
|  |  +-- Main WordPress.org package does not bundle it    |  |
|  +-------------------------------------------------------+  |
|                            |                                 |
|  +-------------------------------------------------------+  |
|  |  WORDPRESS CORE LOADS                                 |  |
|  |  +-- wp-load.php -> wp-config.php -> wp-settings.php    |  |
|  |  +-- plugins_loaded hook fires                         |  |
|  +-------------------------------------------------------+  |
|                            |                                 |
|  +-------------------------------------------------------+  |
|  |  SHIELD-X MAIN PLUGIN (shield-x.php, priority -100)    |  |
|  |  +-- Environment detection (what capabilities available?) |  |
|  |  +-- DI Container initialization                       |  |
|  |  +-- Module loading (ONLY compatible with detected tier)|  |
|  |  +-- File-based cache warmup                           |  |
|  |  +-- Register WP hooks (init, admin_init, shutdown)    |  |
|  +-------------------------------------------------------+  |
|                            |                                 |
|  +-------------------------------------------------------+  |
|  |  MODULES (loaded based on tier)                        |  |
|  |  +-- WAF Module -> Request intercept (always)         |  |
|  |  +-- Heuristic RASP -> Function monitoring (Tier 1)    |  |
|  |  +-- Deep RASP -> uopz/native hooks (Tier 2/3 only)   |  |
|  |  +-- Scanner -> Scheduled scanning (Tier 1)            |  |
|  |  +-- Patch -> WAF-rule virtual patches (always)       |  |
|  |  +-- Intel -> File-based threat cache (Tier 1)         |  |
|  |  +-- Supply -> Install-time verification (always)     |  |
|  |  +-- Update -> Safe updates with rollback (always)     |  |
|  |  +-- Report -> Admin dashboard + white-label (always)  |  |
|  |  +-- AI -> Classical ML (Tier 1) / Cloud API (opt-in)  |  |
|  +-------------------------------------------------------+  |
|                            |                                 |
|  +-------------------------------------------------------+  |
|  |  SHARED SERVICES (tier-adaptive)                      |  |
|  |  +-- Cache -> File-based (T1) / APCu (T2) / Redis (T3) |  |
|  |  +-- Logger -> File append-only (T1) / Syslog (T2+)   |  |
|  |  +-- Crypto -> OpenSSL (always available)              |  |
|  |  +-- Remote -> wp_remote_post (always) / WebSocket (T3)|  |
|  |  +-- AI Engine -> Classical ML (T1) / Cloud (opt-in)   |  |
|  +-------------------------------------------------------+  |
+-------------------------------------------------------------+
```

### 3.2 Boot Sequence (Shared Hosting)

```
[HTTP Request]
    |
    +-- [auto_prepend_file IF available]
    |   +-- Check killswitch
    |   +-- Minimal WAF (IP + signature, no DB)
    |   +-- If blocked: 403 + file log entry
    |
    +-- [WordPress Core Load]
    |
    +-- [Recovery add-on MU bridge, if explicitly installed]
    |   +-- Expose boot/vault state
    |   +-- Keep recovery layers separate from the main package
    |
    +-- [shield-x.php: plugins_loaded -100]
    |   +-- Detect environment tier
    |   +-- Initialize DI container
    |   +-- Load modules for detected tier
    |   +-- Warm file cache
    |
    +-- [WAF Module: init hook]
    |   +-- Load rules from file cache
    |   +-- Evaluate request
    |   +-- Decision: ALLOW / CHALLENGE / BLOCK
    |
    +-- [Heuristic RASP: init hook]
    |   +-- Register wp_filesystem hooks
    |   +-- Register upload validation
    |   +-- Set error/exception handlers
    |
    +-- [WordPress Application]
    |   +-- Normal request processing
    |   +-- RASP monitors via hooks
    |
    +-- [Shutdown]
        +-- Flush audit log to file
        +-- Update metrics cache
        +-- Queue cloud sync (non-blocking, async)
```

---

## 4. Module Breakdown (Tier-Mapped)

### 4.1 WAF Module (All Tiers)

**Purpose:** Block malicious requests before they reach WordPress application code.

**Shared-Hosting Constraints:**
- No mod_security access
- No nginx config access
- Must work within PHP request lifecycle
- Must not use DB for critical path (file cache for rules)

**Architecture:**

```
+-------------------------------------------------------------+
|                    WAF ENGINE (All Tiers)                    |
|                                                              |
|  Rule Storage:                                               |
|  +-------------------------------------------------------+  |
|  |  Compiled rules -> PHP array in /wp-content/uploads/    |  |
|  |  .shieldx/cache/rules.php (OPcache-friendly)            |  |
|  |                                                         |  |
|  |  Update mechanism:                                      |  |
|  |  +-- Cloud pushes rule delta -> file download           |  |
|  |  +-- Plugin recompiles to PHP array on activation       |  |
|  |  +-- NO database dependency for rule evaluation        |  |
|  +-------------------------------------------------------+  |
|                                                              |
|  Evaluation Pipeline (per request, target <1ms):           |
|  +--------------+  +--------------+  +--------------+      |
|  |  Phase 1:    |  |  Phase 2:    |  |  Phase 3:    |      |
|  |  IP Reputation|  |  Rate Limit  |  |  Signature   |      |
|  |              |  |              |  |  Match       |      |
|  |  +-- Flat file|  |  +-- File + DB|  |  +-- Compiled |      |
|  |    blocklist |  |    bucket    |  |    regex     |      |
|  |  +-- GeoIP   |  |  +-- Leaky   |  |  +-- Hash     |      |
|  |    (optional)|  |    bucket    |  |    lookup     |      |
|  +--------------+  +--------------+  +--------------+      |
|  +--------------+  +--------------+                        |
|  |  Phase 4:    |  |  Phase 5:    |                        |
|  |  Behavioral  |  |  Virtual     |                        |
|  |  Score       |  |  Patch       |                        |
|  |              |  |              |                        |
|  |  +-- Classical|  |  +-- WAF rule |                        |
|  |    ML (PHP)  |  |    injection |                        |
|  |  +-- Cloud API|  |  +-- Function |                        |
|  |    (opt-in)  |  |    hook      |                        |
|  +--------------+  +--------------+                        |
|                                                              |
|  Action: ALLOW / CHALLENGE (CAPTCHA) / BLOCK (403) / LOG   |
+-------------------------------------------------------------+
```

**Rule Format (Compiled to PHP):**

```php
// Compiled rule (generated from YAML source, cached as PHP array)
// No YAML parsing at runtime - pre-compiled during plugin update
$rules = [
    'SX-WAF-2026-001' => [
        'priority' => 100,
        'targets' => [
            ['endpoint' => '/wp-json/wp/v2/*', 'methods' => ['GET', 'POST']],
        ],
        'conditions' => [
            ['field' => 'query_string', 'op' => 'libinjection', 'type' => 'sqli'],
            ['field' => 'user_agent', 'op' => 'not_in_list', 'list' => 'known_bots'],
        ],
        'action' => ['type' => 'block', 'code' => 403, 'log' => true],
    ],
];
```

**SQLi Detection (libinjection-style, pure PHP):**

```php
class SQLiDetector {
    // Pure PHP implementation of libinjection tokenization
    // No external dependencies, ~0.5ms per query
    
    private array $fingerprints = [];
    
    public function isSQLi(string $input): bool {
        $tokens = $this->tokenize($input);
        $fingerprint = $this->fingerprint($tokens);
        return isset($this->fingerprints[$fingerprint]);
    }
    
    private function tokenize(string $input): array {
        // Tokenize into: STRING, NUMBER, OPERATOR, KEYWORD, COMMENT, etc.
        // Handle escaping, quoting, comments
        $tokens = [];
        $pos = 0;
        $len = strlen($input);
        
        while ($pos < $len) {
            $char = $input[$pos];
            
            if ($this->isStringStart($char)) {
                $tokens[] = $this->parseString($input, $pos);
            } elseif ($this->isNumberStart($char)) {
                $tokens[] = $this->parseNumber($input, $pos);
            } elseif ($this->isOperator($char)) {
                $tokens[] = $this->parseOperator($input, $pos);
            } elseif ($this->isKeywordStart($char)) {
                $tokens[] = $this->parseKeyword($input, $pos);
            } else {
                $pos++;
            }
        }
        
        return $tokens;
    }
    
    private function fingerprint(array $tokens): string {
        // Generate compact fingerprint from token sequence
        // e.g., 'sos' = string-operator-string (potential injection)
        return implode('', array_map(fn($t) => $t['type'][0], $tokens));
    }
}
```

---

### 4.2 RASP Module (Tier-Adaptive)

**Purpose:** Monitor and block anomalous PHP execution.

**Shared-Hosting Reality:** No uopz, no runkit7, no native extensions. Language constructs (eval, include) cannot be intercepted.

**Tier 1: Heuristic RASP (Pure PHP)**

```
+-------------------------------------------------------------+
|              HEURISTIC RASP (Tier 1 - Shared Hosting)        |
|                                                              |
|  What we CAN do without extensions:                        |
|                                                              |
|  1. disable_functions Audit                                  |
|     +-- Read ini_get('disable_functions')                   |
|     +-- Alert if dangerous functions NOT disabled           |
|     +-- Recommend: exec, shell_exec, system, passthru,      |
|         proc_open, popen, curl_exec, curl_multi_exec        |
|                                                              |
|  2. auto_prepend_file Heuristics                             |
|     +-- If we control auto_prepend_file:                    |
|     |   +-- Monitor all PHP file executions                 |
|     +-- If not:                                             |
|     |   +-- Hook into WordPress load sequence               |
|                                                              |
|  3. WordPress Hook Interception                              |
|     +-- add_action('all', [$this, 'monitorHook'])           |
|     +-- Detect suspicious hook callbacks                    |
|     +-- Block known-bad patterns                            |
|                                                              |
|  4. File Change Detection (Scheduled)                        |
|     +-- Baseline: SHA-256 of all PHP files                  |
|     +-- Scan every 15 minutes via WP-Cron                   |
|     +-- Alert on unexpected modifications                   |
|                                                              |
|  5. wp_filesystem Hook Monitoring                            |
|     +-- Intercept WP_Filesystem operations                  |
|     +-- Log file writes outside expected paths              |
|     +-- Block writes to core directories                    |
|                                                              |
|  6. Upload Validation                                        |
|     +-- Hook upload_mimes                                   |
|     +-- Deep inspection of uploaded files                   |
|     +-- Block PHP in images (GIFAR, etc.)                   |
|                                                              |
|  7. Error Handler as Signal                                  |
|     +-- set_error_handler -> catch eval/include errors      |
|     +-- set_exception_handler -> catch unhandled exceptions |
+-------------------------------------------------------------+
```

**Tier 2: Enhanced RASP (uopz available)**

```php
// Only if uopz is installed (detected at runtime)
if (function_exists('uopz_set_return')) {
    // Can intercept function calls, NOT language constructs
    uopz_set_return('file_get_contents', [$this, 'monitorFileRead'], true);
    uopz_set_return('fopen', [$this, 'monitorFileOpen'], true);
    // Note: eval(), include(), require() CANNOT be intercepted
}
```

**Tier 3: Native RASP (optional .so extension)**

```
# Compiled C extension for dedicated servers
# Hooks into Zend engine for true runtime monitoring
# Ships as optional download, not required
extension=shieldx_native.so
```

---

### 4.3 Scanner Module (All Tiers)

**Purpose:** Detect malware and unauthorized changes.

**Shared-Hosting Constraints:**
- No persistent daemon
- 30-60 second execution limit
- Must chunk processing

**Architecture:**

```
+-------------------------------------------------------------+
|                 SCANNER ENGINE (All Tiers)                  |
|                                                              |
|  Execution Model:                                            |
|  +-------------------------------------------------------+  |
|  |  Chunked Processing with Resume Capability              |  |
|  |                                                         |  |
|  |  1. Build file queue (sorted by mtime, newest first)   |  |
|  |  2. Process 50 files per WP-Cron run                  |  |
|  |  3. Save progress to file (not DB - fewer writes)     |  |
|  |  4. Resume from last position on next run             |  |
|  |  5. Total scan time: ~10-30 min for 50K files       |  |
|  |                                                         |  |
|  |  Memory: Stream files, don't load into memory          |  |
|  |  CPU: Yield every 10 files (usleep(1000))           |  |
|  +-------------------------------------------------------+  |
|                                                              |
|  Detection Methods:                                          |
|  +--------------+  +--------------+  +--------------+      |
|  |  Signature   |  |  Heuristic    |  |  Behavioral  |      |
|  |  (Bloom      |  |  (Entropy +  |  |  (API call   |      |
|  |   filter)    |  |   structure) |  |   patterns)  |      |
|  |              |  |              |  |              |      |
|  |  +-- 50K+    |  |  +-- Entropy  |  |  +-- Function |      |
|  |    malware   |  |    threshold |  |    call graph |      |
|  |    hashes    |  |  +-- Base64   |  |  +-- Data flow |      |
|  |  +-- Regex DB|  |    nesting   |  |    analysis  |      |
|  |  +-- YARA-like|  |  +-- Obfuscation|  |  +-- Dead code |      |
|  |    rules     |  |    detection |  |    detection |      |
|  +--------------+  +--------------+  +--------------+      |
|                                                              |
|  Scan Types:                                                 |
|  +-- Quick:    Core files only      -> 30s, 1 cron run     |
|  +-- Standard: All PHP files        -> 5min, 10 cron runs |
|  +-- Deep:     All files + DB       -> 20min, 40 cron runs |
|  +-- On-demand: Single file/dir     -> Immediate           |
|  +-- Scheduled: Daily/weekly        -> WP-Cron triggered   |
+-------------------------------------------------------------+
```

---

### 4.4 Patch Module (All Tiers)

**Purpose:** Mitigate vulnerabilities before official patches.

**Primary Method (All Tiers): WAF Rule Injection**

```
+-------------------------------------------------------------+
|              VIRTUAL PATCH ENGINE (All Tiers)              |
|                                                              |
|  Patch Distribution:                                         |
|  +-------------------------------------------------------+  |
|  |  1. Cloud detects new CVE                              |  |
|  |  2. Security team writes WAF rule (within 1 hour)     |  |
|  |  3. Rule compiled to PHP array                         |  |
|  |  4. Pushed to CDN edge                                 |  |
|  |  5. Plugin polls every 5 min (or WebSocket push T3)   |  |
|  |  6. Rule saved to file cache                          |  |
|  |  7. WAF loads new rule on next request                |  |
|  +-------------------------------------------------------+  |
|                                                              |
|  Patch Methods (tier-mapped):                              |
|  +-------------------------------------------------------+  |
|  |  Method 1: WAF Rule (ALL TIERS) - 90% of cases         |  |
|  |  -> Block exploit payload at request level             |  |
|  |  -> No file modification                               |  |
|  |  -> Instant activation                                 |  |
|  |                                                         |  |
|  |  Method 2: Function Hook (Tier 2+ only) - 8%           |  |
|  |  -> Intercept vulnerable function via uopz             |  |
|  |  -> Validate/sanitize parameters                       |  |
|  |                                                         |  |
|  |  Method 3: File Hotfix (LAST RESORT, all tiers) - 2%  |  |
|  |  -> ONLY with explicit admin consent                   |  |
|  |  -> Full backup before replacement                     |  |
|  |  -> Exempt from FIM alerts                           |  |
|  |  -> Auto-revert on official patch                    |  |
|  |  -> Clear liability disclaimer                         |  |
|  +-------------------------------------------------------+  |
+-------------------------------------------------------------+
```

---

### 4.5 Intel Module (All Tiers)

**Purpose:** Threat awareness with local caching.

**Shared-Hosting Approach:**

```
+-------------------------------------------------------------+
|           THREAT INTELLIGENCE (Shared-Hosting Optimized)    |
|                                                              |
|  Local Cache (file-based, no DB dependency):                |
|  +-------------------------------------------------------+  |
|  |  /wp-content/uploads/.shieldx/intel/                    |  |
|  |  +-- threat-signatures.bloom (Bloom filter, ~2MB)       |  |
|  |  +-- ip-reputation.cidr (CIDR blocks, ~500KB)         |  |
|  |  +-- attack-patterns.php (Compiled regex, ~1MB)       |  |
|  |  +-- site-baseline.json (Learned profile, ~200KB)     |  |
|  |                                                         |  |
|  |  Update Strategy:                                      |  |
|  |  +-- Critical: Poll every 5 min, apply immediately     |  |
|  |  +-- High:     Poll every 15 min                     |  |
|  |  +-- Standard: Poll every hour                       |  |
|  |  +-- Delta updates only (not full download)          |  |
|  +-------------------------------------------------------+  |
|                                                              |
|  Cloud Communication (minimal, opt-in):                      |
|  +-- Outbound: Only when opt-in telemetry enabled          |
|  +-- Inbound: Poll for updates (can work without opt-in)   |
|  +-- Fallback: If cloud unreachable, use stale cache         |
|  +-- Privacy: No URIs, no headers, no PII transmitted      |
+-------------------------------------------------------------+
```

---

### 4.6 Supply Chain Module (All Tiers)

**Purpose:** Verify plugin/theme integrity.

```
+-------------------------------------------------------------+
|              SUPPLY CHAIN GUARD (All Tiers)                |
|                                                              |
|  Install-Time Verification:                                |
|  +-------------------------------------------------------+  |
|  |  1. WP.org API checksum verification                  |  |
|  |  2. Developer account age check (warn if <30 days)    |  |
|  |  3. Plugin review count + rating check                |  |
|  |  4. Known vulnerability check (local cache)             |  |
|  |  5. Code static analysis (basic, pure PHP)            |  |
|  |  6. Nulled plugin detection (signature matching)      |  |
|  |                                                         |  |
|  |  Trust Score: 0-100                                     |  |
|  |  +-- Score >80: Allow                                   |  |
|  |  +-- Score 50-80: Warn, require confirmation            |  |
|  |  +-- Score <50: Block, log, alert admin               |  |
|  +-------------------------------------------------------+  |
|                                                              |
|  Runtime Monitoring:                                         |
|  +-- Hook into plugin activation/update                    |
|  +-- Verify checksum after every update                    |
|  +-- Detect unexpected new files (scheduled scan)          |
|  +-- Alert on plugin file modification outside updates    |
+-------------------------------------------------------------+
```

---

### 4.7 Update Module (All Tiers)

**Purpose:** Safe updates with automatic rollback.

```
+-------------------------------------------------------------+
|                 SAFE UPDATE ENGINE (All Tiers)              |
|                                                              |
|  Pre-Update:                                                 |
|  1. Compatibility check (PHP version, dependencies)         |
|  2. Vulnerability check (is new version safe?)                |
|  3. Create restore point:                                   |
|     +-- Files: rsync-style diff (only changed files)        |
|     +-- DB:    SQL dump of affected tables                  |
|     +-- Store: Local temp + optional remote (S3/Drive)    |
|  4. Retention: Max 3 restore points, auto-prune oldest      |
|                                                              |
|  During Update:                                              |
|  1. Maintenance mode (custom HTML page, not default WP)     |
|  2. Atomic file replacement (copy new, verify, swap)      |
|  3. Health check: HTTP ping to homepage                     |
|  4. If health check fails -> automatic rollback           |
|                                                              |
|  Post-Update:                                                |
|  1. Smoke test: Check critical paths (homepage, admin)      |
|  2. Performance check: TTFB comparison (before vs after)  |
|  3. If any check fails -> automatic rollback               |
|  4. Success: Clean up old restore point                     |
|                                                              |
|  Rollback Methods:                                           |
|  +-- Fast:    File swap (symlink or rename) - 0-downtime   |
|  +-- Full:    Complete restore from backup                 |
|  +-- Selective: Revert only changed files                    |
+-------------------------------------------------------------+
```

---

### 4.8 Report Module (All Tiers)

**Purpose:** Security visibility without heavy JS frameworks.

**Shared-Hosting Optimization:**
- Admin UI: Vanilla JS + lightweight CSS (not React SPA)
- Real-time: Server-Sent Events fallback (not WebSocket)
- Reports: Generated via WP-Cron, cached as HTML files
- Charts: SVG-based, no external charting library

---


### 4.9 Lockdown Mode (All Tiers)

**Purpose:** Enforce least-privilege on the filesystem. Make everything that does not
need to change read-only, and stop code from executing in directories that should only
ever hold data (uploads, cache, upgrade). This shrinks the attack surface so that an
uploaded payload cannot be browsed-to-and-run, and so that an injected write cannot
silently land on a static file.

**Shared-Hosting Reality (read this before trusting it):**

- On most modern shared hosts the PHP worker runs **as the file owner** (suPHP /
  PHP-FPM / LiteSpeed LSAPI / CGI). `chmod`-based read-only is therefore a *speed bump
  and anti-accident control*, not a hard boundary — code already executing as the owner
  can `chmod` a file back to writable. The high-value control is blocking the *initial*
  execution of an uploaded shell (the no-exec `.htaccess`), because that stops the
  common "upload `.php`, request it" attack **before any code runs**. Lockdown is honest
  about this split: exec-blocking is the primary defense, read-only is defense in depth.
- `chmod()` may be disabled, sandboxed, or a silent no-op. Always verify after applying;
  never assume success.
- `.htaccess` only helps where Apache or LiteSpeed honors it. On pure-Nginx hosts it is
  ignored — Lockdown detects this, falls back to PHP-level exec-blocking via the WAF, and
  reports the reduced coverage rather than pretending the directory is protected.
- **Never** use `php_flag engine off`. It throws 500s under FPM / FastCGI / suPHP / LSAPI
  (i.e. most hosts). Lockdown blocks PHP by **denying access to script files** in data
  directories instead, which is handler-agnostic.
- Tightening permissions on `wp-content/plugins`, `themes`, core, and `wp-content/upgrade`
  **breaks WordPress / plugin / theme updates and uploads**. Lockdown must coordinate with
  the Update Module (§4.7) and provide a maintenance window — see §4.9.6.

---

#### 4.9.1 Lock Policy — What Gets Locked

Every path is resolved into exactly one lock class:

| Lock class | Paths (default policy) | Writable? | Exec? | Target perms |
|------------|------------------------|-----------|-------|--------------|
| **READ-ONLY** | core root + `wp-admin/`, `wp-includes/`, `wp-config.php`, root `.htaccess`, root `index.php`, `wp-content/plugins/*`, `wp-content/themes/*`, `mu-plugins/*` | No | Yes | dir `555`†, file `444`; `wp-config.php` `600`/`640`; `.htaccess` `444` |
| **NO-EXEC (data)** | `wp-content/uploads/`, `wp-content/cache/`, `wp-content/upgrade/`, plugin/theme cache dirs | **Yes** | **No** | dir `755`, file `644` + deny-stub `.htaccess` |
| **WRITABLE (keep)** | `.shieldx/` state dir, session dirs, anything WP must write at runtime | Yes | n/a | unchanged |
| **EXCLUDED** | admin allowlist (rare plugins that legitimately run PHP from `uploads/`) | per host | per host | untouched |

† `555` on `plugins/`/`themes`/core is the aggressive target. It commonly breaks WP on
PHP-as-owner hosts, so the applier tries `555`, verifies, and **falls back to `755`** if
verification fails. `444` files behave the same way — try, verify, fall back to `644`.

"No need to change" is policy-driven, not guessed at runtime: the default policy ships
with the plugin, and the admin can move any path between classes (e.g. add a gallery
plugin's `uploads/` subfolder to EXCLUDED).

---

#### 4.9.2 Architecture

```
+-------------------------------------------------------------+
|                 LOCKDOWN ENGINE (All Tiers)                  |
|                                                              |
|  1. POLICY RESOLVER                                          |
|     +-- Classify every path into READ-ONLY / NO-EXEC /       |
|         WRITABLE / EXCLUDED (default policy + admin overrides)|
|                                                              |
|  2. PRE-FLIGHT (detect, then decide)                         |
|     +-- Server type:  Apache / LiteSpeed / Nginx             |
|     +-- PHP SAPI:      fpm-fcgi / cgi-fcgi / litespeed / apache2handler
|     +-- chmod probe:   write+chmod a temp file, confirm it took
|     +-- Snapshot:      record current octal perms of every    |
|         path Lockdown will touch  ->  manifest.json           |
|                                                              |
|  3. APPLIER (ORDER MATTERS)                                  |
|     +-- (a) Write deny-stub .htaccess into NO-EXEC dirs FIRST |
|         (while the dir is still writable)                     |
|     +-- (b) Write root protect-stub (.htaccess for wp-config, |
|         debug.log, .htaccess itself)                          |
|     +-- (c) Apply wp-config constants (DISALLOW_FILE_EDIT...) |
|     +-- (d) chmod READ-ONLY paths (try strict -> fall back)   |
|                                                              |
|  4. VERIFIER (prove it, or roll back)                        |
|     +-- GET a known sentinel .php under uploads/  ->  expect 403
|     +-- GET homepage + /wp-admin/  ->  expect 200/302         |
|     +-- Re-read perms, confirm they match intent              |
|     +-- ANY failure  ->  AUTO-REVERT from manifest, return    |
|         "applied with reduced coverage" or "reverted"         |
|                                                              |
|  5. REGISTER FIM EXEMPTIONS                                  |
|     +-- Every file Lockdown created/changed is marked         |
|         "expected" so the Scanner (§4.3) never flags it       |
|                                                              |
|  Coverage report  ->  dashboard: shows REAL protection,       |
|  including "host ignores .htaccess" / "chmod not permitted".   |
+-------------------------------------------------------------+
```

---

#### 4.9.3 Exec-Blocking `.htaccess` (the safe directives)

Dropped into every NO-EXEC directory. Denies access to script files instead of toggling
the PHP engine, so it is safe under every Apache/LiteSpeed SAPI:

```apache
# /wp-content/uploads/.htaccess  --  SHIELD-X Lockdown (no-exec data dir)
# Block direct serving/execution of script files. We DENY ACCESS to script
# types; we do NOT use "php_flag engine off" (breaks PHP-FPM/suPHP/LSAPI).

<IfModule mod_authz_core.c>                                  # Apache 2.4+ / LiteSpeed
  <FilesMatch "\.(?i:php|phar|phtml|php[0-9]?|pht|phps|cgi|pl|py|asp|aspx|sh|exe)$">
    Require all denied
  </FilesMatch>
</IfModule>
<IfModule !mod_authz_core.c>                                 # Apache 2.2 fallback
  <FilesMatch "\.(?i:php|phar|phtml|php[0-9]?|pht|phps|cgi|pl|py|asp|aspx|sh|exe)$">
    Order allow,deny
    Deny from all
  </FilesMatch>
</IfModule>

# Belt-and-suspenders: unmap any handler/type that could run these.
<IfModule mod_mime.c>
  RemoveHandler .php .phar .phtml .php3 .php4 .php5 .php7 .pht .phps .cgi .pl .py
  RemoveType    .php .phar .phtml .php3 .php4 .php5 .php7 .pht .phps
</IfModule>

# No directory listing, no CGI.
Options -Indexes -ExecCGI
```

**Allowlist override** (for the rare legitimate PHP under `uploads/`): the admin marks a
subpath EXCLUDED; the applier writes a scoped re-allow stub in that subfolder so the
parent deny still covers everything else.

**Root protect-stub** (written next to `wp-config.php`, appended to the existing rules
so user permalink rules are preserved):

```apache
# SHIELD-X Lockdown  --  protect sensitive root files from direct web access
<FilesMatch "^(wp-config\.php|\.htaccess|\.user\.ini|debug\.log|.*\.bak|.*\.sql)$">
  <IfModule mod_authz_core.c>Require all denied</IfModule>
  <IfModule !mod_authz_core.c>Order allow,deny
    Deny from all</IfModule>
</FilesMatch>
```

---

#### 4.9.4 `wp-config.php` Hardening Constants

```php
// Written by Lockdown above the "/* That's all, stop editing */" marker.
// If wp-config.php is itself read-only, these are injected via a Lockdown MU snippet.

define('DISALLOW_FILE_EDIT', true);   // Kill the in-dashboard plugin/theme code editor.
                                      // Zero functional cost. ON by default in lockdown.

// Aggressive — also disables ALL updates/installs. Gated behind its own toggle,
// auto-suspended by the Update Module during a managed update (see §4.9.6):
// define('DISALLOW_FILE_MODS', true);
```

`DISALLOW_FILE_EDIT` is high-value and risk-free, so it is part of the default lockdown.
`DISALLOW_FILE_MODS` is opt-in because it stops every update path.

---

#### 4.9.5 Reversibility — The Manifest

Lockdown changes nothing it cannot precisely undo. State lives at
`/wp-content/uploads/.shieldx/lockdown/manifest.json`:

```json
{
  "applied_at": 1718800000,
  "server_profile": { "server": "litespeed", "sapi": "litespeed", "chmod_ok": true,
                      "htaccess_honored": true },
  "perms": { "/path/wp-config.php": "0644", "/path/wp-content/plugins": "0755", "...": "..." },
  "files_created": [ "/path/wp-content/uploads/.htaccess",
                     "/path/wp-content/cache/.htaccess" ],
  "constants_added": [ "DISALLOW_FILE_EDIT" ],
  "coverage": { "exec_block": "htaccess", "readonly": "enforced" },
  "hmac": "…"  // integrity, keyed by the §6.3 vault
}
```

`revert` restores each path to its recorded octal mode, deletes only the stubs Lockdown
created, and removes only the constants Lockdown added. This mirrors the Update Module's
restore-point model (§4.7).

---

#### 4.9.6 Self-Protection & Recovery (extends §6.1)

A bad lockdown must never brick the site or lock the admin out permanently. Recovery
paths mirror the existing self-protection mechanisms:

```
+-------------------------------------------------------------+
|            LOCKDOWN SAFETY (consistent with §6.1)            |
|                                                              |
|  Killswitch file:  /wp-content/.shieldx-lockdown-disable     |
|     +-- Present  ->  enforcement skipped on next boot AND     |
|         permissions auto-reverted from manifest on next       |
|         cron/admin load. Drop via FTP to escape instantly.    |
|                                                              |
|  Auto-revert on verify failure:  if homepage or /wp-admin/    |
|     returns 5xx right after apply, Lockdown rolls back within  |
|     the same request before reporting success.                |
|                                                              |
|  WP-CLI:   wp shield-x lockdown revert                        |
|            wp shield-x lockdown status                        |
|                                                              |
|  Manual FTP/SFTP:  delete the Lockdown .htaccess stubs and    |
|     (if needed) the manifest; the plugin re-applies nothing.  |
|                                                              |
|  Update maintenance window:                                  |
|     Update Module (§4.7) calls Lockdown::suspend() BEFORE      |
|     staging files and Lockdown::resume() AFTER the post-update |
|     health check. If the update rolls back, lockdown is        |
|     resumed from the manifest unchanged.                      |
|                                                              |
|  FIM exemption:  every Lockdown-written path is registered     |
|     "expected" with the Scanner (precedent: §4.4 hotfix).      |
+-------------------------------------------------------------+
```

```php
// Update Module integration
public function safeUpdate(string $slug): void {
    $resumeToken = $this->lockdown->suspend();   // lift read-only on plugins/themes/core
    try {
        $this->performStagedUpdate($slug);
        if (!$this->healthCheck()) { $this->rollback(); }
    } finally {
        $this->lockdown->resume($resumeToken);    // re-harden from manifest
    }
}
```

---

#### 4.9.7 Tier / Capability Adaptation

Reuses the `EnvironmentDetector::getCapability()` pattern (§2.1). Coverage is detected,
not assumed, and surfaced to the user:

```php
return match($feature) {
    'lockdown_exec_block' =>
        $profile->htaccessHonored ? 'htaccess'        // Apache / LiteSpeed
                                  : 'waf_php_block',   // Nginx: WAF refuses to dispatch
                                                       // any request resolving to a
                                                       // script under a NO-EXEC path,
                                                       // + advise manual server block
    'lockdown_readonly' =>
        $profile->chmodOk ? 'enforced'
                          : 'unavailable',             // host blocks chmod -> rely on
                                                       // exec_block + DISALLOW_FILE_EDIT
    default => 'baseline',
};
```

| Host shape | exec-block | read-only | What the dashboard says |
|------------|-----------|-----------|--------------------------|
| Apache/LiteSpeed + chmod ok | `.htaccess` | enforced | "Full lockdown active." |
| Nginx + chmod ok | WAF PHP-block | enforced | "Exec-block via WAF; add an Nginx `location` deny for full coverage." |
| chmod disabled | (as above) | unavailable | "Host does not permit permission changes; relying on exec-block + editor lock." |

---

#### 4.9.8 Enablement Flow (user-facing)

- **Single toggle** "Enable Lockdown," or a step in the setup wizard.
- **Dry-run / preview** (default first run, matches the doc's 7-day learning-mode ethos):
  computes and displays the exact diff — every path, target perm, file to create, and
  constant — **without applying**. Nothing changes until the admin confirms.
- **Explicit confirmation** before apply (same consent posture as the §4.4 file hotfix).
- **Granular toggles:** read-only hardening · no-exec data dirs · disable file editor
  (on by default) · disable file mods (aggressive, off) · directory-index off ·
  optional wp-admin IP allowlist (flagged risky for dynamic IPs).
- **Post-apply coverage report** stating the *real* protection level and any host
  limitation, so the user is never given a false sense of security.

---

## Integration Deltas (apply to the existing v2.0 document)

Small additions so 4.9 is wired into the rest of the spec:

- **§3.1 module list** — add a row:
  `+-- Lockdown -> Filesystem least-privilege + exec-block (always, host-adaptive)`
- **§4.7 Update Module** — add the `Lockdown::suspend()` / `resume()` maintenance window
  (snippet in §4.9.6).
- **§6.1 Self-Protection** — add a 6th mechanism: *Lockdown killswitch + auto-revert*
  (`/wp-content/.shieldx-lockdown-disable`, auto-rollback on verify failure).
- **§8.1 REST API** — add:
  ```
  GET    /lockdown            -> Status, coverage, current policy
  POST   /lockdown/preview    -> Dry-run diff (no changes)
  POST   /lockdown/enable     -> Apply (requires confirm flag)
  POST   /lockdown/disable    -> Revert from manifest
  POST   /lockdown/policy     -> Update path classification / allowlist
  ```
- **§8.3 WP-CLI** — add:
  ```bash
  wp shield-x lockdown status
  wp shield-x lockdown preview          # dry-run diff
  wp shield-x lockdown enable [--yes] [--aggressive]
  wp shield-x lockdown disable          # alias: revert
  wp shield-x lockdown reapply          # re-harden from current policy
  ```
- **§9.2 Database Schema** — no new table required (file manifest holds the heavy data).
  Add `{prefix}_shieldx_settings` keys: `lockdown.enabled`, `lockdown.policy`,
  `lockdown.allowlist`, `lockdown.aggressive`, `lockdown.last_coverage`.
- **§9.3 File-Based Storage** — add under `/wp-content/uploads/.shieldx/`:
  ```
  +-- lockdown/
  |   +-- manifest.json      # Pre-lockdown perms + created files + constants
  |   +-- policy.php         # Compiled lock policy (OPcache-friendly)
  ```
- **§12.1 Roadmap, Sprint 3-4 (hardening)** — add:
  `+-- Lockdown mode (permission hardening + exec-block + dry-run preview)`
- **§13 Risk & Mitigation** — add rows:

| Risk | Impact | Likelihood | Mitigation |
|------|--------|------------|------------|
| Lockdown locks admin out / breaks site | High | Low | Dry-run preview, auto-revert on verify failure, killswitch file, WP-CLI/FTP revert |
| Lockdown breaks updates/uploads | High | Medium | `Lockdown::suspend()`/`resume()` window around managed updates; uploads stay writable (no-exec only) |
| Host incompatibility (Nginx / chmod disabled) | Medium | High | Capability detection; WAF exec-block fallback; honest coverage reporting |
| False sense of security on PHP-as-owner hosts | Medium | High | Document that exec-block (not read-only) is the primary control; surface real coverage in dashboard |
| Legitimate plugin runs PHP from uploads | Low | Medium | EXCLUDED allowlist with scoped re-allow stub |

## 5. Data Flow & Execution Model

### 5.1 Request Lifecycle (Shared Hosting)

```
[HTTP Request]
    |
    +-- [auto_prepend_file IF available]
    |   +-- Check killswitch
    |   +-- Minimal WAF (IP + signature, no DB)
    |   +-- If blocked: 403 + file log entry
    |
    +-- [WordPress Core Load]
    |
    +-- [Recovery add-on MU bridge, if explicitly installed]
    |   +-- Expose boot/vault state
    |   +-- Keep recovery layers separate from the main package
    |   +-- Register shutdown handler
    |
    +-- [shield-x.php: plugins_loaded -100]
    |   +-- Detect environment tier
    |   +-- Initialize DI container
    |   +-- Load modules for detected tier
    |   +-- Warm file cache
    |
    +-- [WAF Module: init hook]
    |   +-- Load rules from file cache
    |   +-- Evaluate request
    |   +-- Decision: ALLOW / CHALLENGE / BLOCK
    |
    +-- [Heuristic RASP: init hook]
    |   +-- Register wp_filesystem hooks
    |   +-- Register upload validation
    |   +-- Set error/exception handlers
    |
    +-- [WordPress Application]
    |   +-- Normal request processing
    |   +-- RASP monitors via hooks
    |
    +-- [Shutdown]
        +-- Flush audit log to file
        +-- Update metrics cache
        +-- Queue cloud sync (non-blocking, async)
```

---

### 5.2 Async Job Processing (WP-Cron Based)

```
+-------------------------------------------------------------+
|              JOB PROCESSING (Shared Hosting)                 |
|                                                              |
|  Trigger Methods (tier-mapped):                              |
|  +-------------------------------------------------------+  |
|  |  Tier 1: WP-Cron + External Ping Service               |  |
|  |  +-- WP-Cron fires on traffic (unreliable for low-traffic|  |
|  |  +-- External ping service (free tier) triggers cron   |  |
|  |  +-- Fallback: Admin manual trigger                    |  |
|  |                                                         |  |
|  |  Tier 2: System Crontab + WP-Cron                     |  |
|  |  +-- Real system cron every 5 minutes                  |  |
|  |  +-- wp cron event run --due-now                     |  |
|  |                                                         |  |
|  |  Tier 3: Persistent Worker (Swoole/RoadRunner)       |  |
|  |  +-- Long-running process with job queue               |  |
|  +-------------------------------------------------------+  |
|                                                              |
|  Job Types:                                                  |
|  +-- Scan chunks (50 files per run)                        |
|  +-- Threat intel sync (delta download)                      |
|  +-- Report generation (cached HTML)                         |
|  +-- Backup rotation (prune old restore points)            |
|  +-- Log rotation (compress, archive old logs)             |
|                                                              |
|  State Storage:                                              |
|  +-- Job queue: File-based in /wp-content/uploads/.shieldx/  |
|  +-- Progress: JSON file (not DB)                           |
|  +-- Resume: Read progress file on next run                 |
+-------------------------------------------------------------+
```

---

## 6. Security Model

### 6.1 Self-Protection (Critical for Shared Hosting)

```
+-------------------------------------------------------------+
|              SELF-PROTECTION MECHANISMS                     |
|                                                              |
|  1. Recovery Layer State                                     |
|     +-- Path: private Recovery vault                         |
|     +-- Check: Recovery add-on installer/status              |
|     +-- Effect: Manual recovery candidate preparation        |
|     +-- Recovery: Admin or CLI-approved restore              |
|                                                              |
|  2. Fatal Error Circuit Breaker                              |
|     +-- Track consecutive fatal errors in file              |
|     +-- Threshold: 3 fatals in 5 minutes                     |
|     +-- Action: Auto-disable SHIELD-X, alert admin          |
|     +-- Recovery: Admin re-enables after investigation       |
|                                                              |
|  3. Safe-Mode Boot                                          |
|     +-- If errors detected: load only essential modules     |
|     +-- Essential: WAF (minimal), audit log, killswitch     |
|     +-- Non-essential: scanner, AI, reports deferred       |
|                                                              |
|  4. Self-Update Canary                                       |
|     +-- Staged rollout: 1% -> 5% -> 25% -> 100% over 48h   |
|     +-- Monitor: Error rate, fatal count, support tickets   |
|     +-- Auto-rollback if error rate > baseline + 2 sigma    |
|     +-- Manual override for emergency patches               |
|                                                              |
|  5. Admin Lockout Recovery                                   |
|     +-- WP-CLI: wp shield-x emergency-unlock                |
|     +-- FTP: Create /wp-content/.shieldx-emergency-unlock   |
|     +-- Email: One-time unlock link to admin email          |
|     +-- Secret URL: Pre-configured emergency access URL     |
+-------------------------------------------------------------+
```

---

### 6.2 Audit Log (Tamper-Resistant)

```php
class AuditLog {
    private string $logDir;
    private string $hmacKeyFile;
    
    public function __construct() {
        // HMAC key stored OUTSIDE webroot
        $this->logDir = WP_CONTENT_DIR . '/../.shieldx-logs/';
        $this->hmacKeyFile = WP_CONTENT_DIR . '/../.shieldx-keys/audit.key';
        
        // Ensure directory exists and is not web-accessible
        if (!is_dir($this->logDir)) {
            wp_mkdir_p($this->logDir);
            file_put_contents($this->logDir . '.htaccess', "Deny from all\n");
        }
    }
    
    public function write(array $event): void {
        $entry = [
            'timestamp' => microtime(true),
            'event_id'   => bin2hex(random_bytes(16)),
            'type'       => $event['type'],
            'severity'   => $event['severity'],
            'actor'      => $this->anonymizeActor($event['actor'] ?? ''),
            'action'     => $event['action'],
            'context'    => $this->sanitizeContext($event['context'] ?? []),
            'prev_hash'  => $this->getLastHash(),
        ];
        
        $entry['hash'] = hash_hmac('sha256', json_encode($entry), $this->getHmacKey());
        
        // Append-only file (no modification)
        $logFile = $this->logDir . date('Y-m-d') . '.log';
        file_put_contents($logFile, json_encode($entry) . "\n", FILE_APPEND | LOCK_EX);
        
        // Real-time sync for CRITICAL events (not async)
        if ($event['severity'] === 'critical') {
            $this->syncCriticalEvent($entry);
        }
    }
    
    private function getHmacKey(): string {
        if (!file_exists($this->hmacKeyFile)) {
            $key = random_bytes(32);
            wp_mkdir_p(dirname($this->hmacKeyFile));
            file_put_contents($this->hmacKeyFile, $key, LOCK_EX);
            chmod($this->hmacKeyFile, 0600);
            return $key;
        }
        return file_get_contents($this->hmacKeyFile);
    }
    
    private function anonymizeActor(string $actor): string {
        // Hash IP addresses, truncate user agents
        // Remove query parameters from URIs
        return $actor;
    }
    
    private function sanitizeContext(array $context): array {
        // Remove passwords, tokens, session IDs
        // Truncate large values
        return $context;
    }
}
```

---

### 6.3 Cryptographic Architecture

```
+-------------------------------------------------------------+
|              CRYPTO VAULT (Shared-Hosting Compatible)         |
|                                                              |
|  Key Storage:                                                |
|  +-------------------------------------------------------+  |
|  |  Master Key: Defined in wp-config.php by user        |  |
|  |  define('SHIELDX_MASTER_KEY', '...');                  |  |
|  |                                                         |  |
|  |  Fallback: Generate and store outside webroot        |  |
|  |  Path: /home/user/.shieldx-keys/master.key            |  |
|  |  (above public_html, not web-accessible)               |  |
|  |                                                         |  |
|  |  If neither available: Use WordPress auth salt       |  |
|  |  (weaker, but functional)                            |  |
|  +-------------------------------------------------------+  |
|                                                              |
|  Derived Keys (HKDF-SHA256):                                |
|  +-- Audit Log Key    -> HMAC-SHA256 for log integrity     |
|  +-- API Token Key    -> AES-256-GCM for cloud comms     |
|  +-- Session Key      -> ChaCha20 for admin sessions       |
|  +-- Backup Key       -> AES-256-GCM for backup encryption |
|                                                              |
|  Algorithms:                                                 |
|  +-- Encryption: AES-256-GCM (PHP 7.1+ OpenSSL)         |
|  +-- Hashing: SHA-256 for integrity, bcrypt for passwords   |
|  +-- Random: random_bytes() (CSPRNG, PHP 7+)             |
+-------------------------------------------------------------+
```

---

## 7. AI/ML Architecture (Pure PHP)

### 7.1 Classical ML for Shared Hosting

**No ONNX. No FFI. No cloud dependency (unless opt-in).**

```
+-------------------------------------------------------------+
|              CLASSICAL ML ENGINE (Tier 1 - Pure PHP)       |
|                                                              |
|  Models (all implemented in pure PHP, no extensions):       |
|  +-------------------------------------------------------+  |
|  |  1. Decision Tree Classifier                           |  |
|  |     +-- Request risk scoring (0-1)                     |  |
|  |     +-- Features: URI length, param count, entropy     |  |
|  |     +-- Training: Pre-trained on attack corpus         |  |
|  |     +-- Inference: ~0.3ms (tree traversal)            |  |
|  |                                                         |  |
|  |  2. Logistic Regression (SGD-trained)                  |  |
|  |     +-- Bot detection (human vs automated)              |  |
|  |     +-- Features: Header patterns, timing, sequence    |  |
|  |     +-- Inference: ~0.2ms (dot product + sigmoid)     |  |
|  |                                                         |  |
|  |  3. Naive Bayes Classifier                           |  |
|  |     +-- File upload risk scoring                      |  |
|  |     +-- Features: Extension, magic bytes, entropy      |  |
|  |     +-- Inference: ~0.1ms                           |  |
|  |                                                         |  |
|  |  4. Isolation Forest (simplified)                    |  |
|  |     +-- Anomaly detection for file access               |  |
|  |     +-- Inference: ~0.5ms                           |  |
|  +-------------------------------------------------------+  |
|                                                              |
|  Model Storage:                                               |
|  +-- Serialized PHP arrays in /wp-content/uploads/.shieldx/  |
|  +-- Models pre-trained offline, shipped with plugin       |
|  +-- Monthly updates via plugin update (delta weights)     |
|                                                              |
|  Performance:                                               |
|  +-- Total inference time: <1ms per request                |
|  +-- Memory: <5MB for all models                           |
|  +-- No external dependencies                               |
+-------------------------------------------------------------+
```

**Example: Decision Tree for Request Classification**

```php
class RequestClassifier {
    private array $tree;
    
    public function __construct() {
        // Pre-trained tree, shipped with plugin
        $this->tree = require SHIELDX_PATH . '/data/models/request_tree.php';
    }
    
    public function classify(array $features): float {
        $node = $this->tree;
        
        while (isset($node['split'])) {
            $value = $features[$node['feature']] ?? 0;
            $node = $value <= $node['threshold'] ? $node['left'] : $node['right'];
        }
        
        return $node['probability']; // 0.0 to 1.0
    }
    
    public function extractFeatures(Request $request): array {
        return [
            'uri_length' => strlen($request->uri),
            'param_count' => count($request->query),
            'param_entropy' => $this->entropy(implode('', $request->query)),
            'has_sql_keywords' => $this->hasSQLKeywords($request->query),
            'has_script_tags' => $this->hasScriptTags($request->body),
            'user_agent_rare' => $this->isRareUserAgent($request->userAgent),
            'request_rate' => $this->getRequestRate($request->ip),
        ];
    }
}
```

---

### 7.2 Behavioral Profiling (File-Based Persistence)

```php
class BehavioralProfiler {
    private string $profileFile;
    private array $profile = [];
    private int $writeBatch = 0;
    
    public function __construct() {
        $this->profileFile = WP_CONTENT_DIR . '/uploads/.shieldx/profiles.json';
        $this->load();
    }
    
    private function load(): void {
        if (file_exists($this->profileFile)) {
            $this->profile = json_decode(file_get_contents($this->profileFile), true) ?? [];
        }
    }
    
    public function learn(string $key, float $value): void {
        if (!isset($this->profile[$key])) {
            $this->profile[$key] = ['count' => 0, 'mean' => 0, 'm2' => 0];
        }
        
        $p = &$this->profile[$key];
        $p['count']++;
        $delta = $value - $p['mean'];
        $p['mean'] += $delta / $p['count'];
        $p['m2'] += $delta * ($value - $p['mean']);
        
        $this->writeBatch++;
        if ($this->writeBatch >= 100) {
            $this->persist();
        }
    }
    
    public function score(string $key, float $value): float {
        if (!isset($this->profile[$key]) || $this->profile[$key]['count'] < 30) {
            return 0.5; // Insufficient data
        }
        
        $p = $this->profile[$key];
        $std = sqrt($p['m2'] / $p['count']);
        if ($std == 0) return 0;
        
        $zScore = abs($value - $p['mean']) / $std;
        return min(1.0, $zScore / 3.0);
    }
    
    private function persist(): void {
        file_put_contents($this->profileFile, json_encode($this->profile), LOCK_EX);
        $this->writeBatch = 0;
    }
}
```

---

### 7.3 Cloud AI (Opt-In Only)

```
+-------------------------------------------------------------+
|              CLOUD AI API (Tier 1 - Opt-In Only)             |
|                                                              |
|  When to use:                                                |
|  +-- Complex threat analysis (not real-time blocking)        |
|  +-- Report generation (not per-request)                     |
|  +-- Model retraining feedback (batched, not real-time)    |
|                                                              |
|  Data Privacy:                                               |
|  +-------------------------------------------------------+  |
|  |  BEFORE sending to cloud:                              |  |
|  |  +-- Strip all query parameters                        |  |
|  |  +-- Hash IP addresses (SHA-256)                       |  |
|  |  +-- Truncate user agents to family only               |  |
|  |  +-- Remove cookies, auth tokens, session IDs          |  |
|  |  +-- Aggregate: Send counts, not individual events     |  |
|  |                                                         |  |
|  |  NEVER send:                                           |  |
|  |  +-- Raw URIs with query strings                     |  |
|  |  +-- POST body content                                 |  |
|  |  +-- Usernames, emails, PII                            |  |
|  |  +-- Database content                                  |  |
|  +-------------------------------------------------------+  |
|                                                              |
|  Consent:                                                    |
|  +-- Explicit opt-in during setup                          |
|  +-- Can be disabled at any time                            |
|  +-- No functionality degraded if disabled                 |
|  +-- EU data residency option (Frankfurt)                  |
+-------------------------------------------------------------+
```

---

## 8. API & Integration Layer

### 8.1 REST API (WordPress Native)

```
Base: /wp-json/shield-x/v2/

Authentication:
+-- WordPress nonce (browser)
+-- Application Password (external)
+-- API key + HMAC (service integrations)

Endpoints:
GET    /status              -> Plugin health, tier detection, security score
GET    /threats             -> Active threats (paginated)
POST   /threats/{id}/resolve -> Mark resolved
GET    /scans               -> Scan history
POST   /scans               -> Trigger scan (returns job ID)
GET    /scans/{id}          -> Scan progress + results
GET    /patches             -> Applied virtual patches
POST   /patches/{id}/revert -> Revert patch
GET    /logs                -> Audit log (file-based, paginated)
GET    /settings            -> Current config
POST   /settings            -> Update config
GET    /reports             -> Generated reports
POST   /reports             -> Generate report (async)
POST   /emergency/unlock    -> Admin lockout recovery
```

---

### 8.2 Real-Time Updates (Tier-Mapped)

```
Tier 1: Long-Polling AJAX
+-- Client polls every 30 seconds
+-- Server holds connection for 25s (comet-style)
+-- Returns new events since last poll
+-- Fallback for all browsers

Tier 2: Server-Sent Events
+-- Persistent HTTP connection
+-- Server pushes events as they occur
+-- Auto-reconnect on disconnect
+-- Lower latency than polling

Tier 3: WebSocket
+-- True bidirectional streaming
+-- Lowest latency
+-- Requires persistent worker
+-- Optional, not required
```

---

### 8.3 WP-CLI Commands

```bash
# Core commands
wp shield-x status                    # Show tier, capabilities, health
wp shield-x scan [--type=quick|standard|deep]
wp shield-x scan status               # Show current scan progress
wp shield-x threat list
wp shield-x threat resolve <id>
wp shield-x patch list
wp shield-x patch apply <id>
wp shield-x patch revert <id>
wp shield-x config get <key>
wp shield-x config set <key> <value>
wp shield-x report generate [--format=html|pdf|csv]
wp shield-x backup create [--label="pre-update"]
wp shield-x backup restore <id>
wp shield-x integrity check
wp shield-x update safe [--plugin=<slug>] [--all]
wp shield-x emergency-disable       # Create killswitch file
wp shield-x emergency-enable        # Remove killswitch file
wp shield-x emergency-unlock        # Admin lockout recovery
wp shield-x tier detect             # Show detected environment tier
```

---

## 9. Database Schema (Shared-Hosting Optimized)

### 9.1 Design Principles

- **Minimize writes:** High-volume events go to files, not DB
- **Minimize tables:** Fewer tables = easier shared hosting
- **Minimize indexes:** Each index is a write penalty
- **Use appropriate types:** No JSON columns on MySQL 5.7 (use TEXT + PHP serialize)

### 9.2 Custom Tables

```sql
-- Security events (SUMMARIES ONLY - high-volume details in files)
CREATE TABLE {prefix}_shieldx_event_summaries (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    summary_date DATE NOT NULL,
    event_type VARCHAR(50) NOT NULL,
    severity ENUM('critical','high','medium','low','info') NOT NULL,
    count INT UNSIGNED DEFAULT 0,
    first_seen DATETIME NOT NULL,
    last_seen DATETIME NOT NULL,
    sample_event_id VARCHAR(32),
    UNIQUE KEY uk_date_type_sev (summary_date, event_type, severity),
    KEY idx_date (summary_date)
) ENGINE=InnoDB;

-- Active threats (low volume, high value)
CREATE TABLE {prefix}_shieldx_threats (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    threat_id VARCHAR(64) NOT NULL UNIQUE,
    type VARCHAR(50) NOT NULL,
    severity ENUM('critical','high','medium','low') NOT NULL,
    status ENUM('active','resolved','false_positive','ignored') DEFAULT 'active',
    source VARCHAR(100),
    description TEXT,
    affected_path VARCHAR(500),
    first_detected DATETIME NOT NULL,
    last_detected DATETIME NOT NULL,
    resolved_at DATETIME,
    resolved_by BIGINT UNSIGNED,
    KEY idx_status_severity (status, severity),
    KEY idx_type (type)
) ENGINE=InnoDB;

-- Virtual patches
CREATE TABLE {prefix}_shieldx_patches (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    patch_id VARCHAR(32) NOT NULL UNIQUE,
    cve VARCHAR(50),
    affected_plugin VARCHAR(100),
    affected_versions VARCHAR(255),
    method ENUM('waf_rule','function_hook','capability_restriction') NOT NULL,
    rules TEXT, -- Serialized PHP array (MySQL 5.7 compatible)
    applied_at DATETIME,
    reverted_at DATETIME,
    status ENUM('pending','applied','reverted','superseded') DEFAULT 'pending',
    KEY idx_cve (cve),
    KEY idx_status (status)
) ENGINE=InnoDB;

-- File integrity baseline
CREATE TABLE {prefix}_shieldx_files (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    file_path VARCHAR(500) NOT NULL,
    file_hash VARCHAR(64) NOT NULL,
    file_size INT UNSIGNED,
    last_modified DATETIME,
    plugin_slug VARCHAR(100),
    is_core TINYINT(1) DEFAULT 0,
    is_modified TINYINT(1) DEFAULT 0,
    scan_time DATETIME,
    UNIQUE KEY uk_path (file_path(255)),
    KEY idx_plugin (plugin_slug),
    KEY idx_modified (is_modified)
) ENGINE=InnoDB;

-- Scan jobs
CREATE TABLE {prefix}_shieldx_scans (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    scan_id VARCHAR(32) NOT NULL UNIQUE,
    type ENUM('quick','standard','deep','ondemand') NOT NULL,
    status ENUM('pending','running','completed','failed','cancelled') DEFAULT 'pending',
    started_at DATETIME NOT NULL,
    completed_at DATETIME,
    files_total INT UNSIGNED DEFAULT 0,
    files_scanned INT UNSIGNED DEFAULT 0,
    threats_found INT UNSIGNED DEFAULT 0,
    threats_cleaned INT UNSIGNED DEFAULT 0,
    results TEXT, -- Serialized summary (details in files)
    KEY idx_status (status),
    KEY idx_started (started_at)
) ENGINE=InnoDB;

-- Settings (replaces options table bloat)
CREATE TABLE {prefix}_shieldx_settings (
    setting_key VARCHAR(100) NOT NULL PRIMARY KEY,
    setting_value LONGTEXT,
    updated_at DATETIME NOT NULL,
    KEY idx_updated (updated_at)
) ENGINE=InnoDB;

-- Multi-site management (agency tier)
CREATE TABLE {prefix}_shieldx_sites (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_url VARCHAR(255) NOT NULL,
    api_key VARCHAR(64) NOT NULL,
    last_sync DATETIME,
    security_score TINYINT UNSIGNED,
    active_threats INT UNSIGNED DEFAULT 0,
    status ENUM('active','warning','critical','offline') DEFAULT 'active',
    config TEXT, -- Serialized
    UNIQUE KEY uk_url (site_url(255))
) ENGINE=InnoDB;
```

---

### 9.3 File-Based Storage (High-Volume Data)

```
/wp-content/uploads/.shieldx/
+-- cache/
|   +-- rules.php              # Compiled WAF rules
|   +-- intel-signatures.bloom # Bloom filter
|   +-- ip-reputation.dat      # CIDR blocks
|   +-- models/                # Serialized ML models
+-- logs/
|   +-- 2026-06-18.log         # Daily audit log (append-only)
|   +-- 2026-06-17.log         # Rotated, compressed after 7 days
|   +-- archive/               # gzipped old logs
+-- profiles/
|   +-- request.json           # Behavioral profiles
|   +-- file-access.json
+-- jobs/
|   +-- queue.json             # Pending jobs
|   +-- scan-progress.json     # Current scan state
|   +-- backup-manifest.json   # Restore points
+-- restore/
|   +-- 20260618-143022/       # Restore point (timestamped)
|   +-- 20260617-091511/
+-- .htaccess                  # Deny from all
```

---

## 10. Performance & Scalability

### 10.1 Targets (Shared Hosting)

| Metric | Target | Measurement |
|--------|--------|-------------|
| TTFB Impact | <5ms | Blackfire / Query Monitor |
| Memory Footprint | <50MB | `memory_get_usage(true)` |
| DB Queries | <=2 per request | Query Monitor |
| File Reads | <=5 per request | Custom instrumentation |
| Scan Chunk | 50 files / 30s | Benchmark suite |
| AI Inference | <1ms | Microtime diff |
| Cron Job | <25s execution | WP-Cron safe |

### 10.2 Optimization Strategies

```
+-------------------------------------------------------------+
|              SHARED-HOSTING OPTIMIZATIONS                   |
|                                                              |
|  1. OPcache Utilization                                     |
|     +-- All rules compiled to PHP arrays                   |
|     +-- Models as PHP arrays (not JSON parse at runtime)     |
|     +-- Autoloader map pre-generated                       |
|     +-- Config cached as PHP file                          |
|                                                              |
|  2. File Cache (No APCu/Redis dependency)                    |
|     +-- WAF rules: /uploads/.shieldx/cache/rules.php       |
|     +-- Threat intel: Binary files (not DB)                |
|     +-- Profiles: JSON with batch writes                   |
|     +-- Logs: Append-only (fastest file operation)         |
|                                                              |
|  3. Lazy Loading                                           |
|     +-- Modules load only when needed                      |
|     +-- AI models load only on anomaly detection           |
|     +-- Scanner loads only during scan                     |
|     +-- Report generator loads only on report page        |
|                                                              |
|  4. Chunked Processing                                     |
|     +-- Scans: 50 files per cron run                     |
|     +-- Updates: Staged rollout (5% -> 25% -> 100%)        |
|     +-- Intel sync: Delta updates only                     |
|     +-- Log rotation: Daily, compress after 7 days       |
|                                                              |
|  5. Request Short-Circuit                                   |
|     +-- IP blocklist: O(1) hash lookup                   |
|     +-- Rate limit: Leaky bucket in memory (per request)   |
|     +-- Signature match: Compiled regex (no parse)         |
|     +-- Early return: Block before WordPress loads         |
|                                                              |
|  6. Cache Exclusion (Security Routes)                       |
|     +-- /wp-login.php -> Always cache-exclude              |
|     +-- /wp-admin/* -> Always cache-exclude                |
|     +-- /wp-json/* -> Always cache-exclude                 |
|     +-- /xmlrpc.php -> Always cache-exclude                |
|     +-- /wp-admin/admin-ajax.php -> Always cache-exclude   |
|                                                              |
|     Document: Static page cache hits are LOW RISK          |
|     (no user input, no PHP execution)                       |
+-------------------------------------------------------------+
```

---

## 11. Deployment & Distribution

### 11.1 WordPress.org (Free Tier)

```
Requirements Checklist:
[ ] Text domain: 'shield-x' in all strings
[ ] POT file included for translators
[ ] uninstall.php removes all tables/options/cron jobs
[ ] WCAG 2.1 AA compliant admin UI (vanilla JS, not React)
[ ] No external CDN dependencies (all assets bundled)
[ ] No phone-home without explicit consent
[ ] GPLv3 license
[ ] No obfuscated code
[ ] No eval() or base64_decode in shipped code
[ ] Passes WordPress.org plugin review
```

### 11.2 Distribution Channels

| Channel | Tier | Features |
|---------|------|----------|
| **WordPress.org** | Free | Core WAF, scanner, hardening, 2FA, file integrity |
| **Direct Download** | Pro | Virtual patching, AI detection, safe updates, white-label reports |
| **GitHub** | Open Core | Public repo with core modules |
| **Composer** | Developer | `composer require shield-x/shield-x`, headless mode |

### 11.3 Update Mechanism (Self-Update with Canary)

```php
class SelfUpdateManager {
    private string $apiEndpoint = 'https://api.shield-x.io/v1/updates';
    
    public function check(): ?array {
        $response = wp_remote_post($this->apiEndpoint, [
            'body' => [
                'version'   => SHIELDX_VERSION,
                'php'       => PHP_VERSION,
                'wp'        => get_bloginfo('version'),
                'tier'      => $this->environment->getTier(),
                'license'   => $this->getLicenseKey(),
                'site_hash' => $this->getAnonymousSiteHash(), // For canary grouping
            ],
        ]);
        
        return json_decode(wp_remote_retrieve_body($response), true);
    }
    
    public function canUpdate(): bool {
        // Canary rollout: only update if in allowed percentage
        $siteHash = $this->getAnonymousSiteHash();
        $rolloutPercent = $this->getRolloutPercent(); // 1, 5, 25, 100
        
        $sitePercent = hexdec(substr($siteHash, 0, 2)) / 255 * 100;
        return $sitePercent <= $rolloutPercent;
    }
    
    public function download(string $version): string {
        $url = "{$this->apiEndpoint}/download/{$version}";
        $file = download_url($url);
        
        // Verify GPG signature
        if (!$this->verifySignature($file)) {
            throw new SecurityException('Update signature verification failed');
        }
        
        return $file;
    }
    
    public function install(string $file): void {
        // Create restore point first
        $backup = $this->backup->create('pre-self-update');
        
        // Staged replacement
        $tempDir = WP_CONTENT_DIR . '/uploads/.shieldx/updates/' . uniqid();
        wp_mkdir_p($tempDir);
        
        // Extract and verify
        $result = unzip_file($file, $tempDir);
        if (is_wp_error($result)) {
            throw new UpdateException('Extraction failed: ' . $result->get_error_message());
        }
        
        // Verify extracted files
        if (!$this->verifyExtractedFiles($tempDir)) {
            throw new UpdateException('File verification failed');
        }
        
        // Atomic swap
        $pluginDir = WP_PLUGIN_DIR . '/shield-x';
        $backupDir = $pluginDir . '-backup-' . time();
        
        rename($pluginDir, $backupDir);
        rename($tempDir . '/shield-x', $pluginDir);
        
        // Health check
        if (!$this->healthCheck()) {
            // Rollback
            $this->rollback($backupDir, $pluginDir);
            throw new UpdateException('Health check failed, rolled back');
        }
        
        // Clean up
        $this->recursiveDelete($backupDir);
    }
}
```

---

## 12. Development Roadmap

### 12.1 Phase 1: MVP (Months 1-3) - Shared Hosting Baseline

```
Sprint 1-2: Foundation
+-- Plugin bootstrap with environment detection
+-- MU boot protector with killswitch + circuit breaker
+-- auto_prepend_file setup helper (optional)
+-- File-based cache system
+-- Pure PHP DI container
+-- Admin UI (vanilla JS, WCAG 2.1 AA)

Sprint 3-4: Core Security (All Tiers)
+-- WAF with compiled rules (file-based cache)
+-- Rate limiting (file + DB bucket algorithm)
+-- Login hardening (2FA, brute-force, path obfuscation)
+-- File integrity monitoring (scheduled scanning)
+-- Audit logging (file-based, append-only, HMAC chain)
+-- WP-CLI commands

Sprint 5-6: Intelligence (All Tiers)
+-- Classical ML models (decision trees, logistic regression, naive bayes)
+-- Behavioral profiling (file-based persistence)
+-- Threat intelligence cache (file-based, delta updates)
+-- Vulnerability scanner (chunked, WP-Cron based)
+-- WordPress.org submission + review feedback

Deliverables:
+-- Free plugin on WordPress.org
+-- All features work on standard shared hosting
+-- <5ms TTFB impact verified
+-- <50MB RAM footprint verified
+-- i18n complete (POT file, text domain)
+-- uninstall.php removes all traces
+-- WCAG 2.1 AA admin UI
```

### 12.2 Phase 2: Intelligence Layer (Months 4-6)

```
Sprint 7-8: Enhanced AI (Tier 1 + Cloud Opt-In)
+-- Classical ML model improvements (more features, better accuracy)
+-- Cloud AI API integration (opt-in, anonymized)
+-- Behavioral profile sharing (anonymized, opt-in)
+-- False-positive feedback loop

Sprint 9-10: Advanced Defense (Tier 2+ Enhancements)
+-- uopz-based RASP (if available)
+-- APCu/Redis cache support (if available)
+-- System cron integration (if available)
+-- inotify file monitoring (if available)
+-- Server-Sent Events for real-time updates

Sprint 11-12: Cloud Platform
+-- Multi-site dashboard (agency tier)
+-- White-label client reports
+-- Cloud threat intelligence aggregation
+-- Virtual patching distribution network
+-- API for CI/CD integration

Deliverables:
+-- Pro tier (direct download)
+-- Agency dashboard
+-- Cloud AI opt-in
+-- Tier 2/3 enhancements
```

### 12.3 Phase 3: Enterprise (Months 7-9)

```
Sprint 13-14: Scale
+-- Edge WAF integration (Cloudflare/CloudFront)
+-- Redis cache support (full)
+-- Horizontal scaling support
+-- SOC 2 compliance features (audit trails, access controls)

Sprint 15-16: Automation
+-- Incident response automation
+-- Auto-isolation (quarantine compromised sites)
+-- Auto-restore from clean backup
+-- API for CI/CD security gates
+-- Webhook notifications

Sprint 17-18: Intelligence
+-- Predictive vulnerability scoring
+-- Attack campaign detection
+-- Cross-site correlation (for agencies)
+-- LLM security assistant (cloud-only, opt-in)

Deliverables:
+-- Enterprise tier
+-- SOC 2 compliance aids
+-- Full automation suite
+-- LLM assistant (cloud)
```

### 12.4 Phase 4: AI-Native (Months 10-12)

```
Sprint 19-20: Autonomy
+-- Autonomous threat response (with human approval for destructive actions)
+-- Self-healing capabilities (auto-patch, auto-restore)
+-- Adaptive rule generation (classical ML, not LLM)
+-- Deception technology (honeypot endpoints)

Sprint 21-22: Ecosystem
+-- Plugin marketplace integration
+-- Security-as-a-service API
+-- Managed security tier (human-in-the-loop)
+-- Partner program for agencies

Sprint 23-24: Platform
+-- WordPress security platform concept
+-- Custom security policies
+-- Advanced analytics
+-- Enterprise SLA
```

---

## 13. Risk & Mitigation

| Risk | Impact | Likelihood | Mitigation |
|------|--------|------------|------------|
| False positives blocking legitimate users | High | Medium | 7-day learning mode, challenge mode, admin override |
| Performance degradation on shared hosting | High | Medium | Adaptive resource limits, fallback modes, optional modules |
| AI model bias / evasion | Medium | Medium | Diverse training data, adversarial testing, human review |
| Plugin conflicts | Medium | High | Extensive compatibility testing, conflict detection, safe mode |
| Denial of service | Medium | Low | Rate limiting, resource quotas, circuit breakers |
| Supply chain attack | Medium | Medium | Developer verification, code audit, signature check |
| Zero-day exploit | High | Medium | Heuristic RASP, virtual patching, behavioral detection |
| Credential stuffing | Medium | High | AI bot detection, progressive delays, 2FA |
| Self-inflicted DoS (DB write storm) | High | Low | File-based logging, hourly DB rollups, log rotation |
| Admin lockout | High | Low | Multiple recovery paths (WP-CLI, FTP, email, secret URL) |
| Self-update failure | High | Low | Canary rollout, auto-rollback, health checks |
| Cache bypass (WAF not invoked) | Medium | High | Document cache exclusion, edge rules, cache-exclude security routes |

---

*Document Version: 2.0*
*Last Updated: June 2026*
*Classification: Internal - Product Development*
*Target Environment: PHP 7.4+ Shared Hosting*
