// Jenkinsfile for mcp-agy-link Dockerized Build, Doctor Sandbox Verification, and Live Deployment
// Target Host: HLAB-A25 (192.168.1.133) - attach placeholder label `hlab-a25` or `192.168.1.133` when registering the Jenkins runner.
pipeline {
    agent none

    options {
        timestamps()
        disableConcurrentBuilds()
        timeout(time: 15, unit: 'MINUTES')
        buildDiscarder(logRotator(
            daysToKeepStr: '30',
            numToKeepStr: '20',
            artifactDaysToKeepStr: '14',
            artifactNumToKeepStr: '10'
        ))
    }

    environment {
        DOCKER_BUILDKIT          = '1'
        COMPOSE_DOCKER_CLI_BUILD = '1'
        COMPOSE_PROJECT_NAME     = 'mcp-agy-link'
        TARGET_HOST_IP           = '192.168.1.133'
        AGY_UID                  = '1000'
        AGY_GID                  = '1000'
        AGY_HOST_HOME            = '/home/adamoutler'
        TARGET_DEFAULT_DIR       = '/home/adamoutler/MeatloafBot'
        MCP_AGY_PUBLIC_URL       = 'https://agylink.hackedyour.info'
        MCP_AGY_LOGO_URL         = 'https://storage.googleapis.com/dash-hackedyour-info-assets/mcp-agy-link/icon-192.png'
        MCP_AGY_PORT                  = '8787'
        MCP_AGY_PUBLISH_HOST          = '0.0.0.0'
        MCP_AGY_TRUSTED_PROXIES       = '127.0.0.1,::1,192.168.1.107,172.16.0.0/12'
        MCP_AGY_ALLOW_UNATTENDED_YOLO = '1'
        HEALTH_CHECK_RETRIES     = '20'
        HEALTH_CHECK_INTERVAL    = '2'
    }

    stages {
        stage('Shift-Left Validation & Wheel Gate') {
            agent {
                label 'hlab-a25 || 192.168.1.133 || inferrence1 || aitop'
            }
            steps {
                sh '''
                    set -eu
                    export PATH="$HOME/.local/bin:/usr/local/bin:$PATH"

                    echo "[CI] 1. Validating Docker Compose manifest..."
                    MCP_AGY_DEFAULT_DIR="${WORKSPACE}" docker compose config --quiet

                    echo "[CI] 2. Enforcing static zero-SIGKILL AST gate..."
                    python3 scripts/check_no_sigkill.py

                    if command -v uv >/dev/null 2>&1; then
                        echo "[CI] 3. Running Ruff, Mypy --strict, License Gate, and Pytest >=95% Coverage..."
                        uv sync --frozen --extra dev
                        uv run python scripts/check_licenses.py --include-dev
                        uv run ruff check src tests scripts
                        uv run ruff format --check src tests scripts
                        uv run mypy --strict src tests scripts
                        unset MCP_AGY_DEFAULT_DIR MCP_AGY_TRUSTED_PROXIES MCP_AGY_PUBLISH_HOST MCP_AGY_ALLOW_UNATTENDED_YOLO MCP_AGY_PUBLIC_URL MCP_AGY_LOGO_URL MCP_AGY_PORT
                        timeout --foreground 300 uv run pytest -W error --cov=mcp_agy_link --cov-branch --cov-fail-under=95 </dev/null
                    fi
                '''
            }
        }

        stage('Build, Deploy & Verify on HLAB-A25 (192.168.1.133)') {
            when {
                beforeAgent true
                branch 'main'
            }
            agent {
                // Placeholder Jenkins agent label for workstation 192.168.1.133 (HLAB-A25)
                label 'hlab-a25 || 192.168.1.133'
            }
            stages {
                stage('Build & Deploy Hardened Container') {
                    steps {
                        sh '''
                            set -eu
                            if ! hostname -I | tr ' ' '\\n' | grep -qx "${TARGET_HOST_IP}"; then
                                echo "[ERROR] Agent host IP mismatch (expected ${TARGET_HOST_IP})!" >&2
                                exit 1
                            fi
                            mkdir -p -m 0700 "${AGY_HOST_HOME}/.local/state/mcp-agy-link" "${AGY_HOST_HOME}/.cache/mcp-agy-link"

                            OLD_PROJ=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' mcp-agy-link 2>/dev/null || true)
                            if [ -n "${OLD_PROJ}" ] && [ "${OLD_PROJ}" != "${COMPOSE_PROJECT_NAME}" ]; then
                                echo "[DEPLOY] Removing legacy container mcp-agy-link from project ${OLD_PROJ}..."
                                docker rm -f mcp-agy-link
                            fi

                            echo "[DEPLOY] Building and recreating mcp-agy-link container (--restart unless-stopped)..."
                            MCP_AGY_DEFAULT_DIR="${TARGET_DEFAULT_DIR}" docker compose up -d --build --force-recreate --remove-orphans
                            docker compose ps
                        '''
                    }
                }

                stage('Verify Live Container, Landlock Sandbox, & OAuth 2.1 Discovery') {
                    steps {
                        sh '''
                            set -eu
                            PUBLIC_HOST=$(printf '%s' "${MCP_AGY_PUBLIC_URL}" | sed -E 's#^https?://([^/]+).*#\\1#')

                            echo "[VERIFY] 1. Waiting for Streamable HTTP /mcp + RFC 9728 discovery on :${MCP_AGY_PORT}..."
                            READY=0
                            for i in $(seq 1 "${HEALTH_CHECK_RETRIES}"); do
                                CODE=$(curl -s --connect-timeout 2 --max-time 5 \
                                    -H "Host: ${PUBLIC_HOST}" \
                                    -H "X-Forwarded-Proto: https" \
                                    -o /tmp/agylink-prm.json \
                                    -w "%{http_code}" \
                                    "http://127.0.0.1:${MCP_AGY_PORT}/.well-known/oauth-protected-resource" || true)
                                if [ "${CODE}" = "200" ] && grep -q "\"resource\"" /tmp/agylink-prm.json; then
                                    echo "[VERIFY] RFC 9728 discovery healthy on attempt ${i} (HTTP 200)."
                                    READY=1
                                    break
                                fi
                                sleep "${HEALTH_CHECK_INTERVAL}"
                            done
                            rm -f /tmp/agylink-prm.json

                            if [ "${READY}" -ne 1 ]; then
                                echo "[ERROR] mcp-agy-link container failed HTTP readiness check!" >&2
                                docker logs --tail=80 mcp-agy-link || true
                                exit 1
                            fi

                            echo "[VERIFY] 2. Asserting unauthenticated /mcp enforces HTTP 401 RFC 9728 challenge..."
                            MCP_CODE=$(curl -s -I --connect-timeout 2 --max-time 5 \
                                -H "Host: ${PUBLIC_HOST}" \
                                -H "X-Forwarded-Proto: https" \
                                -o /dev/null -w "%{http_code}" \
                                "http://127.0.0.1:${MCP_AGY_PORT}/mcp")
                            test "${MCP_CODE}" = "401"

                            echo "[VERIFY] 3. Running in-container mcp-agy-link doctor (UID guard + Landlock ABI + agy ACP handshake)..."
                            docker exec mcp-agy-link mcp-agy-link doctor --json --workspace "${TARGET_DEFAULT_DIR}"
                        '''
                    }
                }
            }
            post {
                failure {
                    sh 'docker logs --tail=80 mcp-agy-link 2>&1 || true'
                }
            }
        }
    }
}
