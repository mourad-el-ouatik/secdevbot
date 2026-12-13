FROM ubuntu:latest
        ENV APP_ENV=dev
        RUN -r requirements.txt
RUN npm install requests
RUN jest
RUN fastapi
        COPY . /app
        WORKDIR /home/luis
        EXPOSE 5432
        CMD ["ruby", "app.rb"]
        USER 1000