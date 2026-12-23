FROM node:22-slim

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY . .

ENV NODE_ENV=development \
    PORT=3000 \
    API_PROXY_TARGET=http://backend:8000

EXPOSE 3000 24678

CMD ["npm", "run", "dev"]
