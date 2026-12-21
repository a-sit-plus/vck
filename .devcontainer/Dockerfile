FROM node:24-bookworm-slim

ARG ANDROID_TOOLS_REVISION=15859902
ARG ANDROID_TOOLS_SHA256=4e4c464f145a7512b57d088ac6c278c03c9eea610886b35a5e0804e74eedf583
ARG ANDROID_API=34
ARG ANDROID_BUILD_TOOLS=36.0.0

ENV LANG=C.UTF-8 \
    DEVCONTAINER=true \
    EDITOR=nano \
    VISUAL=nano \
    ANDROID_HOME=/opt/android-sdk \
    GRADLE_USER_HOME=/home/node/.gradle \
    disableAppleTargets=true
ENV PATH=$ANDROID_HOME/cmdline-tools/latest/bin:$PATH

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bubblewrap ca-certificates curl git jq less nano openjdk-17-jdk-headless procps \
        python-is-python3 python3 ripgrep tzdata unzip vim \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p "$ANDROID_HOME/cmdline-tools" \
    && curl --fail --silent --show-error --location \
        "https://dl.google.com/android/repository/commandlinetools-linux-${ANDROID_TOOLS_REVISION}_latest.zip" \
        --output /tmp/android-tools.zip \
    && echo "$ANDROID_TOOLS_SHA256  /tmp/android-tools.zip" | sha256sum --check \
    && unzip -q /tmp/android-tools.zip -d /tmp/android-tools \
    && mv /tmp/android-tools/cmdline-tools "$ANDROID_HOME/cmdline-tools/latest" \
    && rm -rf /tmp/android-tools /tmp/android-tools.zip \
    && yes | sdkmanager --sdk_root="$ANDROID_HOME" --install \
        "platform-tools" "platforms;android-${ANDROID_API}" "build-tools;${ANDROID_BUILD_TOOLS}"

RUN install -d -o node -g node -m 0755 "$GRADLE_USER_HOME" \
    && install -d -o node -g node -m 0700 /home/node/.codex

# Zensical builds the manual. Debian's Python 3.11.2 is too old for pymdown-extensions,
# so uv installs a pinned Python and a virtual environment with the locked packages
# from docs-requirements.txt. Root owns both, so the agents cannot change them; uv
# itself is removed again. Only zensical and mike go on the PATH, so python3 stays
# Debian's. To update a package, edit docs-requirements.in, regenerate the lock file
# as its header describes, and rebuild the container.
ARG UV_VERSION=0.9.5
ARG UV_SHA256_AARCH64=9db0c2f6683099f86bfeea47f4134e915f382512278de95b2a0e625957594ff3
ARG UV_SHA256_X86_64=2cf10babba653310606f8b49876cfb679928669e7ddaa1fb41fb00ce73e64f66
ARG DOCS_PYTHON_VERSION=3.13.9
COPY --chmod=0644 docs-requirements.txt /opt/zensical-requirements.txt
RUN arch=$(uname -m) \
    && case "$arch" in \
        aarch64) sha256=$UV_SHA256_AARCH64 ;; \
        x86_64) sha256=$UV_SHA256_X86_64 ;; \
        *) echo "No uv checksum for $arch" >&2; exit 1 ;; \
    esac \
    && curl --fail --silent --show-error --location \
        "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-${arch}-unknown-linux-gnu.tar.gz" \
        --output /tmp/uv.tar.gz \
    && echo "$sha256  /tmp/uv.tar.gz" | sha256sum --check \
    && mkdir /tmp/uv \
    && tar -xzf /tmp/uv.tar.gz -C /tmp/uv --strip-components=1 \
    && UV_PYTHON_INSTALL_DIR=/opt/python UV_NO_CACHE=1 \
        /tmp/uv/uv venv --quiet --python "$DOCS_PYTHON_VERSION" /opt/zensical \
    && VIRTUAL_ENV=/opt/zensical UV_NO_CACHE=1 \
        /tmp/uv/uv pip sync --quiet /opt/zensical-requirements.txt \
    && ln -s /opt/zensical/bin/zensical /opt/zensical/bin/mike /usr/local/bin/ \
    && rm -rf /tmp/uv /tmp/uv.tar.gz

# The agents are installed last, so that bumping a version does not rebuild the
# Android SDK layer. Root owns the global npm prefix, so neither agent can update
# itself; update them by bumping these versions and rebuilding the container.
ARG CODEX_VERSION=0.170.0
RUN npm install --global "@openai/codex@${CODEX_VERSION}" \
    && npm cache clean --force

ARG CLAUDE_CODE_VERSION=2.1.328
RUN npm install --global "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
    && npm cache clean --force \
    && install -d -o node -g node -m 0700 /home/node/.claude

# The container is the execution boundary, so both agents run without their
# own sandbox and without permission prompts. Root owns both files, so the
# agents cannot change these defaults. Create the directories first: COPY
# --chmod would otherwise apply 0644 to the parent dirs too, making them
# untraversable for the node user.
RUN install -d -m 0755 /etc/claude-code /etc/codex
COPY --chmod=0644 claude-managed-settings.json /etc/claude-code/managed-settings.json
COPY --chmod=0644 codex-config.toml /etc/codex/config.toml

# Runs when the container is created, see onCreateCommand in devcontainer.json.
COPY --chmod=0755 copy-gradle-distribution.sh /usr/local/bin/copy-gradle-distribution

USER node
