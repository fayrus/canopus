from canopus.api import create_app
from canopus.config import Config

app = create_app()

if __name__ == "__main__":
    app.run(host=Config.HOST, port=Config.PORT, debug=False, use_reloader=False)
