# syntax=docker/dockerfile:1
# KageFinder imajı. Keşif araçları denenmiş sürümlere sabitlenmiştir; biri
# derlenemezse imaj yine oluşur ve panel o aracı "Kurulu değil" olarak gösterir.

FROM golang:1.25-bookworm AS tools
# Araçlar imajdaki Go'dan yeni bir sürüm isteyebilir; gereken derleyici otomatik indirilir.
ENV GOBIN=/out GOFLAGS=-trimpath GOTOOLCHAIN=auto CGO_ENABLED=0
RUN apt-get update && apt-get install -y --no-install-recommends libpcap-dev && rm -rf /var/lib/apt/lists/* && mkdir -p /out /wordlists
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0 || echo "UYARI: subfinder derlenemedi"
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1 || echo "UYARI: dnsx derlenemedi"
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build go install github.com/projectdiscovery/httpx/cmd/httpx@v1.13.0 || echo "UYARI: httpx derlenemedi"
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build go install github.com/projectdiscovery/alterx/cmd/alterx@v0.1.0 || echo "UYARI: alterx derlenemedi"
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build go install github.com/projectdiscovery/tlsx/cmd/tlsx@v1.5.1 || echo "UYARI: tlsx derlenemedi"
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build go install github.com/projectdiscovery/katana/cmd/katana@v1.9.0 || echo "UYARI: katana derlenemedi"
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build go install github.com/projectdiscovery/asnmap/cmd/asnmap@v1.2.0 || echo "UYARI: asnmap derlenemedi"
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build go install github.com/lc/gau/v2/cmd/gau@v2.2.4 || echo "UYARI: gau derlenemedi"
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build go install github.com/tomnomnom/assetfinder@v0.1.1 || echo "UYARI: assetfinder derlenemedi"
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build go install github.com/gwen001/github-subdomains@v1.2.2 || echo "UYARI: github-subdomains derlenemedi"
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build go install github.com/owasp-amass/amass/v4/cmd/amass@v4.2.0 || echo "UYARI: amass derlenemedi"
# findomain Rust ile yazılmıştır; hazır ikili dosya sabit sürümden indirilir.
RUN apt-get update && apt-get install -y --no-install-recommends unzip && rm -rf /var/lib/apt/lists/* \
 && (curl -fsSL --max-time 120 -o /tmp/findomain.zip https://github.com/Findomain/Findomain/releases/download/10.0.1/findomain-linux.zip \
 && unzip -q -o /tmp/findomain.zip findomain -d /out && chmod 0755 /out/findomain && rm -f /tmp/findomain.zip || echo "UYARI: findomain indirilemedi")
# naabu paket yakalama kitaplığına bağlanır; çalışma imajıyla aynı Debian sürümünde derlenir.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build CGO_ENABLED=1 go install github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.8.0 || echo "UYARI: naabu derlenemedi"
# puredns, çok geniş kelime listelerini massdns ile çözer ve wildcard yanıtlarını ayıklar.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build go install github.com/d3mondev/puredns/v2@v2.1.1 || echo "UYARI: puredns derlenemedi"
RUN (git clone -q --depth 1 --branch v1.1.0 https://github.com/blechschmidt/massdns /tmp/massdns && make -C /tmp/massdns >/dev/null \
 && cp /tmp/massdns/bin/massdns /out/massdns && rm -rf /tmp/massdns) || echo "UYARI: massdns derlenemedi"
# Kelime listeleri ve açık çözücüler. Biri indirilemezse imaj yine oluşur; panel o kipi "imajda yok" olarak gösterir.
#   dns.txt        geniş kip, dnsx ile       (SecLists, 110.000 kelime)
#   huge.txt       çok geniş kip, puredns ile (n0kovo, yaklaşık 3 milyon kelime)
#   resolvers.txt  puredns için açık çözücüler (trickest/resolvers)
RUN curl -fsSL --max-time 120 -o /wordlists/dns.txt https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-110000.txt || echo "UYARI: geniş kelime listesi indirilemedi"
RUN curl -fsSL --max-time 300 -o /wordlists/huge.txt https://raw.githubusercontent.com/n0kovo/n0kovo_subdomains/main/n0kovo_subdomains_huge.txt || echo "UYARI: çok geniş kelime listesi indirilemedi"
RUN curl -fsSL --max-time 60 -o /wordlists/resolvers.txt https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt || echo "UYARI: çözücü listesi indirilemedi"

FROM golang:1.25-bookworm AS build
WORKDIR /src
COPY go.mod VERSION ./
COPY cmd ./cmd
COPY internal ./internal
COPY web ./web
ARG KAGEFINDER_COMMIT=""
RUN --mount=type=cache,target=/root/.cache/go-build go test ./... \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X kagefinder/internal/app.Version=$(cat VERSION) -X kagefinder/internal/app.Commit=${KAGEFINDER_COMMIT}" -o /kagefinder ./cmd/kagefinder

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libpcap0.8 \
 && (apt-get install -y --no-install-recommends whatweb || echo "UYARI: whatweb kurulamadı") \
 && (apt-get install -y --no-install-recommends chromium fonts-liberation || echo "UYARI: chromium kurulamadı") \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /state && chown 65532:65532 /state
COPY --from=tools /out/ /usr/local/bin/
COPY --from=tools /wordlists/ /opt/wordlists/
COPY --from=build /kagefinder /kagefinder
ENV HOME=/tmp XDG_CONFIG_HOME=/tmp/.config XDG_CACHE_HOME=/tmp/.cache
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/kagefinder"]
