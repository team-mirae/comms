FROM node:26-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY src src
ENV COMMS_HOME=/home/node/.comms
RUN mkdir -p /home/node/.comms && chown node:node /home/node/.comms
USER node
ENTRYPOINT ["node", "/app/src/cli.ts"]
