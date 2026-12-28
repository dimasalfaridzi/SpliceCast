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
    env: {
      NODE_ENV: 'production',
      PORT: '9000',
      UV_THREADPOOL_SIZE: '16',
      SSAI_CONFIG_FILE: './config/outputs.json',
      SSAI_CACHE_DIR: './ad_cache',
      HLS_ROOT: './hls_out',
      ADASSET_ROOT: './adasset_cache',
      VAST_REQUEST_TIMEOUT_MS: '3000'
    }
  }]
};
