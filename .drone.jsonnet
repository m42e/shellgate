local pipeline(name, rustVersion) = {
  kind: 'pipeline',
  type: 'docker',
  name: name,
  platform: { os: 'linux', arch: 'amd64' },
  steps: [
    {
      name: 'frontend',
      image: 'node:24-alpine',
      pull: 'if-not-exists',
      commands: [
        'npm --prefix web ci',
        'npm --prefix web test',
        'npm --prefix web run build',
      ],
    },
    {
      name: 'build',
      image: 'rust:' + rustVersion + '-bookworm',
      pull: 'always',
      commands: [
        // Native TLS dependencies use CMake and the PTY tests invoke kill.
        'apt-get update',
        'apt-get install -y --no-install-recommends cmake procps',
        'cargo test --locked',
        'cargo build --locked --release',
        'mkdir -p dist',
        'cp target/release/shellgate dist/shellgate-linux-x64',
        'dist/shellgate-linux-x64 --help',
      ],
    },
  ],
  trigger: { event: ['push', 'pull_request', 'tag'] },
};

[
  pipeline('linux-amd64', '1'),
]
