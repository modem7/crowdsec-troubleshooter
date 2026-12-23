# End-to-end harness: check_ip.sh against a real, throwaway CrowdSec LAPI.
# Build from the repo root: docker build -f tests/e2e/Dockerfile -t ts-e2e .
# hadolint ignore=DL3007
FROM crowdsecurity/crowdsec:v1.8.3
RUN apk add --no-cache bash curl jq
COPY lib/ /app/lib/
COPY checks/ /app/checks/
COPY capability_check.sh troubleshoot.sh /app/
COPY tests/e2e/run.sh /e2e/run.sh
ENTRYPOINT ["bash", "/e2e/run.sh"]
