from flask import Flask, render_template
from flask_wtf.csrf import CSRFError
from flask_wtf.csrf import CSRFProtect
from mysql.connector import Error

from config import Config
from database import close_database_resources, open_database_connection
from routes.auth_routes import auth_bp, limiter
from routes.dashboard_routes import dashboard_bp
from routes.account_routes import account_bp
from routes.transaction_routes import transaction_bp
from routes.authorization_routes import authorization_bp
from routes.alert_routes import alert_bp
from routes.notification_routes import notification_bp
from routes.security_routes import security_bp
from routes.report_routes import report_bp
from routes.profile_routes import profile_bp
from routes.admin_routes import admin_bp

csrf = CSRFProtect()


def create_app(config_object=Config):
    app = Flask(__name__)
    if isinstance(config_object, dict):
        app.config.from_mapping(config_object)
    else:
        app.config.from_object(config_object)
    csrf.init_app(app)
    limiter.init_app(app)
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(account_bp)
    app.register_blueprint(transaction_bp)
    app.register_blueprint(authorization_bp)
    app.register_blueprint(alert_bp)
    app.register_blueprint(notification_bp)
    app.register_blueprint(security_bp)
    app.register_blueprint(report_bp)
    app.register_blueprint(profile_bp)
    app.register_blueprint(admin_bp)

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/db-test")
    def database_test():
        connection = None
        cursor = None
        try:
            connection = open_database_connection()
            cursor = connection.cursor()
            cursor.execute("SELECT DATABASE()")
            database_name = cursor.fetchone()[0]
            return {
                "status": "success",
                "message": "MySQL connection successful.",
                "database": database_name,
            }, 200
        except (ConnectionError, Error) as error:
            app.logger.error("Database connection test failed: %s", error)
            return {
                "status": "error",
                "message": "Unable to connect to MySQL. Check DB_HOST, DB_USER, DB_PASSWORD, and DB_NAME.",
            }, 503
        finally:
            close_database_resources(cursor, connection)

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        return render_template("errors/500.html", message=error.description), 400

    @app.errorhandler(429)
    def handle_rate_limit(error):
        return render_template(
            "errors/500.html",
            message="Too many attempts. Please wait a moment before trying again.",
        ), 429

    @app.errorhandler(403)
    def handle_forbidden(error):
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def handle_not_found(error):
        return render_template("errors/404.html"), 404

    @app.errorhandler(500)
    def handle_server_error(error):
        return render_template("errors/500.html", message="An unexpected server error occurred."), 500

    return app


app = create_app()


if __name__ == "__main__":
    app.run(debug=app.config["DEBUG"])
