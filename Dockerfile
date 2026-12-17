FROM node:22-alpine
RUN apk add --no-cache ffmpeg
WORKDIR /app
COPY motion33.mjs package.json server.mjs messenger-api.mjs commerce.mjs bots29.mjs pay29.mjs index.html ./
USER node
CMD ["node", "server.mjs"]
