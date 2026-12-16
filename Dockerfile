FROM node:22-alpine
WORKDIR /app
COPY package.json server.mjs messenger-api.mjs commerce.mjs bots29.mjs pay29.mjs index.html ./
USER node
CMD ["node", "server.mjs"]
