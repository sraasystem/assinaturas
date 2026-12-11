FROM node:22-bookworm-slim

WORKDIR /opt/signature-prototype
COPY package.json ./
RUN apt-get update \
    && apt-get install -y --no-install-recommends libstdc++6 python3 make g++ \
    && npm install --omit=dev \
    && apt-get purge -y --auto-remove python3 make g++ \
    && rm -rf /var/lib/apt/lists/*
COPY server.mjs ./
COPY public ./public

ENV NODE_ENV=production
ENV PORT=3000
ENV DATA_DIR=/data
RUN mkdir -p /data && chown -R node:node /opt/signature-prototype /data
USER node

EXPOSE 3000
VOLUME ["/data"]
CMD ["npm", "start"]
