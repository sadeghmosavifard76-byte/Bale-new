FROM node:22-alpine
WORKDIR /app
COPY *.js shop.txt ./
USER node
EXPOSE 3000
CMD ["node","bot.js"]
