FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY *.js ./
COPY scripts ./scripts
COPY data ./data
RUN mkdir -p data/repos data/uploads && chown -R node:node /app
USER node
ENV NODE_ENV=production
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${PORT:-8787}/health || exit 1
CMD ["node", "server.js"]
