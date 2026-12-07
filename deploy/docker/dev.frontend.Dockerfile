FROM node:22@sha256:452a97b71465cc1dfb61eddf8e5f3b6f156bab7de21f37d25d8a61eaccc24844 AS build

RUN npm install -g serve
COPY src/mqueryfront /app
WORKDIR /app
RUN yarn install --legacy-peer-deps
CMD ["npm", "start"]
