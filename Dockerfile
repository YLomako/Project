# Этап 1: сборка бинарника
FROM golang:1.24-alpine AS builder

WORKDIR /build

# Копируем модули и скачиваем зависимости
COPY go.mod go.sum ./
RUN go mod download

# Копируем весь код и собираем бинарник
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o firewall ./cmd/main.go

# Этап 2: минимальный образ для запуска
FROM alpine:latest

WORKDIR /app

# Копируем бинарник из этапа сборки
COPY --from=builder /build/firewall .

# Копируем веб-шаблоны (если есть папка web)
COPY --from=builder /build/web ./web

# rules.json не копируем — он создастся автоматически при запуске

# Открываем порты
EXPOSE 8080 5354/udp

# Запускаем firewall с интерфейсом eth0
ENTRYPOINT ["./firewall", "--start", "--interface=eth0"]