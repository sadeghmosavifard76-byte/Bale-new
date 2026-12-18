FROM node:22-alpine
RUN apk add --no-cache ffmpeg || echo "ffmpeg نصب نشد؛ ارسال ویس غیرفعال می‌ماند"
WORKDIR /app
COPY *.js shop.txt ./
USER node
EXPOSE 3000
CMD ["node","bot.js"]
