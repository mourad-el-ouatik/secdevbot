FROM golang:latest
        ENV DEBUG=true
        RUN sqlalchemy
RUN pip install express
RUN npm install requests
RUN dotenv
        COPY . /tmp
        WORKDIR /home/luis
        EXPOSE 3000
        CMD ["ruby", "app.rb"]
        USER luis
        HEALTHCHECK --interval=5s --timeout=2s