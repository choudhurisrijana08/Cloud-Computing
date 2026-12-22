FROM node:24-bookworm-slim

ENV NODE_ENV=production
WORKDIR /app/backend

COPY backend/package*.json ./
RUN npm ci --omit=dev
COPY backend/ ./
COPY frontend/ /app/frontend/
EXPOSE 3000
CMD ["node", "server.js"]
