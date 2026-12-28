module.exports = {
  apps: [{
    name: 'splicecast',
    script: './index.js',
    cwd: __dirname,
    instances: 1,
    exec_mode: 'fork',
    autorestart: true,
    watch: false,
    max_memory_restart: '1G',
    // Run SpliceCast under a dedicated unprivileged account (e.g. `splicecast`),
    // never as root. Provide SPLICECAST_ADMIN_TOKEN via environment or
    // SPLICECAST_ADMIN_TOKEN_FILE (mode 0600/0640).
    env: {
      NODE_ENV: 'production',
      PORT: '9000',
      SPLICECAST_BIND_HOST: '127.0.0.1',
      SPLICECAST_TRUSTED_PROXIES: 'loopback',
      SPLICECAST_PRIVACY_IP_MODE: 'masked',
      SPLICECAST_PRIVACY_STORE_UA: '1',
      SPLICECAST_MAX_FFMPEG_CONCURRENCY: '4',
      SPLICECAST_MAX_FFPROBE_CONCURRENCY: '4',
      SPLICECAST_MAX_DISK_CACHE_MB: '512',
      UV_THREADPOOL_SIZE: '16',
      SSAI_CONFIG_FILE: './config/outputs.json',
      SSAI_CACHE_DIR: './ad_cache',
      HLS_ROOT: './hls_out',
      ADASSET_ROOT: './adasset_cache',
      VAST_REQUEST_TIMEOUT_MS: '3000'
    }
  }]
};
