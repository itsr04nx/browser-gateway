FROM node:22-alpine AS ui-build
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci
COPY ui ./ui
COPY src ./src
COPY scripts ./scripts
COPY vite.config.ts tsconfig.json ./
RUN npm run build

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
COPY gateway ./gateway
COPY templates ./templates
COPY --from=ui-build /build/dist ./dist

EXPOSE 8080 53/udp 53/tcp

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]
