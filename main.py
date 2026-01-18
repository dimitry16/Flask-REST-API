from flask import Flask, request, jsonify, send_file
from google.cloud import datastore
from google.cloud import storage
import io
import os
import requests
import json

from six.moves.urllib.request import urlopen
from jose import jwt
from authlib.integrations.flask_client import OAuth

app = Flask(__name__)
app.secret_key = "SECRET_KEY"

# client = datastore.Client()
datastore_client = datastore.Client()

# CONSTANTS
USERS = "users"
COURSES = "courses"
AVATAR = "avatar"
AVATAR_BUCKET = "cs493_hw6_users_avatar"
STUDENTS = "students"

ERROR_INVALID_400 = {"Error": "The request body is invalid"}
UNAUTHORIZED_401 = {"Error": "Unauthorized"}
NO_PERMISSION_403 = {"Error": "You don't have permission on this resource"}
ERROR_NOT_FOUND_404 = {"Error": "Not found"}
ERROR_INVALID_409 = {"Error": "Enrollment data is invalid"}


# Update the values of the following 3 variables
CLIENT_ID = os.environ["AUTH0_CLIENT_ID"]
CLIENT_SECRET = os.environ["AUTH0_CLIENT_SECRET"]
DOMAIN = os.environ["AUTH0_DOMAIN"]

ALGORITHMS = ["RS256"]

oauth = OAuth(app)

auth0 = oauth.register(
    "auth0",
    client_id=CLIENT_ID,
    client_secret=CLIENT_SECRET,
    api_base_url="https://" + DOMAIN,
    access_token_url="https://" + DOMAIN + "/oauth/token",
    authorize_url="https://" + DOMAIN + "/authorize",
    client_kwargs={
        "scope": "openid profile email",
    },
)

# This code is adapted from the Auth0 quickstart backend Python documentation
# https://auth0.com/docs/quickstart/backend/python/01-authorization#create-the-jwt-validation-decorator


class AuthError(Exception):
    def __init__(self, error, status_code):
        self.error = error
        self.status_code = status_code


@app.errorhandler(AuthError)
def handle_auth_error(ex):
    response = jsonify(ex.error)
    response.status_code = ex.status_code
    return response


# Verify the JWT in the request's Authorization header
def verify_jwt(request):
    if "Authorization" in request.headers:
        auth_header_parts = request.headers["Authorization"].split()
        if len(auth_header_parts) != 2 or auth_header_parts[0].lower() != "bearer":
            raise AuthError(
                {
                    "code": "invalid_header",
                    "description": "Authorization header must be in the format 'Bearer <token>'",
                },
                401,
            )
        token = auth_header_parts[1]
    else:
        raise AuthError({"code": "no auth header", "description": "Authorization header is missing"}, 401)

    jsonurl = urlopen("https://" + DOMAIN + "/.well-known/jwks.json")
    jwks = json.loads(jsonurl.read())
    try:
        unverified_header = jwt.get_unverified_header(token)
    except jwt.JWTError:
        return {"code": "invalid_header", "description": "Invalid header. " "Use an RS256 signed JWT Access Token"}
    if unverified_header["alg"] == "HS256":
        return {"code": "invalid_header", "description": "Invalid header. " "Use an RS256 signed JWT Access Token"}
    rsa_key = {}
    for key in jwks["keys"]:
        if key["kid"] == unverified_header["kid"]:
            rsa_key = {"kty": key["kty"], "kid": key["kid"], "use": key["use"], "n": key["n"], "e": key["e"]}
    if rsa_key:
        try:
            payload = jwt.decode(
                token,
                rsa_key,
                algorithms=ALGORITHMS,
                audience=CLIENT_ID,
                issuer="https://" + DOMAIN + "/",
            )
        except jwt.ExpiredSignatureError:
            return {"code": "token_expired", "description": "token is expired"}
        except jwt.JWTClaimsError:
            raise AuthError(
                {"code": "invalid_claims", "description": "incorrect claims," " please check the audience and issuer"},
                401,
            )
        except Exception:
            raise AuthError({"code": "invalid_header", "description": "Unable to parse authentication" " token."}, 401)

        return payload
    else:
        raise AuthError({"code": "no_rsa_key", "description": "No RSA key in JWKS"}, 401)


@app.route("/")
def index():
    return "Please navigate to /users to use this API"


@app.route("/" + USERS + "/<int:user_id>", methods=["GET"])
def get_user(user_id):
    """Returns the JSON object of the user matching the user_id with
    a 200 status code. Otherwise, if JWT is missing or invalid a 401 status
    code is returned. If the JWT is valid, but the user doesn’t exist or  JWT
    doesn’t belong to either an admin or to the user whose ID, a 403 status
    code is returned"""

    host_url = request.host_url
    # Check if a jwt is provided
    if "Authorization" in request.headers:
        payload = verify_jwt(request)

    else:
        payload = None

    # Gets user data matching the provided user_id
    user = get_user_helper(user_id)

    if payload and "code" not in payload:
        query = datastore_client.query(kind=USERS)
        query.add_filter("sub", "=", payload["sub"])
        users = list(query.fetch())

        # Returns a 403 code if the JWT is valid, but the user doesn’t exist..
        if not users and not user:
            return jsonify(NO_PERMISSION_403), 403

        if users[0]["role"] == "admin" or user["sub"] == payload["sub"]:
            processed_data = []
            # Adds newly generated ids to all of the JSON objects
            for user in users:
                user_data = dict(user)
                courses_urls = []

                if "courses" in user_data:
                    for course in user_data["courses"]:
                        courses_url = host_url + COURSES + "/" + str(course)
                        courses_urls.append(courses_url)

                    user_data["courses"] = courses_urls
                user_data["id"] = user.key.id
                processed_data.append(user_data)

            user = processed_data[0]
            return jsonify(user), 200  # OK

        else:
            return jsonify(NO_PERMISSION_403), 403

    else:
        return jsonify(UNAUTHORIZED_401), 401


def get_user_helper(user_id):
    """Returns the user data matching the provided user_id. Otherwise,
    returns None."""
    key = datastore_client.key(USERS, user_id)
    return datastore_client.get(key)


@app.route("/" + USERS, methods=["GET"])
def get_all_users():
    """Returns all users stored in the database with a 200 status code if
    requested by admin. If no JWT is provided, returns a 401 status code. If
    JWT is invalid, a 403 status code returned."""

    # Check if a jwt is provided
    if "Authorization" in request.headers:
        payload = verify_jwt(request)

    else:
        payload = None

    if payload and "code" not in payload:
        query = datastore_client.query(kind=USERS)
        query.add_filter("sub", "=", payload["sub"])
        users = list(query.fetch())

        if not users:
            return jsonify(ERROR_NOT_FOUND_404), 404

        if users[0]["role"] == "admin":
            query = datastore_client.query(kind=USERS)
            all_users = list(query.fetch())

            processed_data = []
            processed_user_data = {}
            # Creates new dict with id, role and sub only
            for user in all_users:
                user_data = dict(user)
                processed_user_data["id"] = user.key.id
                processed_user_data["role"] = user_data["role"]
                processed_user_data["sub"] = user_data["sub"]
                processed_data.append(processed_user_data)
                processed_user_data = {}

            return jsonify(processed_data), 200  # OK
        else:
            return jsonify(NO_PERMISSION_403), 403
    else:
        return jsonify(UNAUTHORIZED_401), 401


@app.route("/" + USERS + "/<int:user_id>" + "/" + AVATAR, methods=["POST"])
def create_update_user_avatar(user_id):
    """Creates an avatar for a user and return url response if JWT is owned by
    the user. If the request is missing the key "file" a 400 status code is
    return. If JWT is missing or invalid a 401 status code is returned. If the
    JWT is valid, but doesn’t belong to the user whose ID is provided, a 403
    status code is returned"""

    if "file" not in request.files:
        return jsonify(ERROR_INVALID_400), 400

    self_url = request.base_url

    file_obj = request.files["file"]

    # Check if a jwt is provided
    if "Authorization" in request.headers:
        payload = verify_jwt(request)

    else:
        payload = None

    # Gets user data matching the provided user_id
    user = get_user_helper(user_id)

    if payload and "code" not in payload:
        query = datastore_client.query(kind=USERS)
        query.add_filter("sub", "=", payload["sub"])
        users = list(query.fetch())

        # Returns a 403 code if the JWT is valid, but the user doesn’t exist..
        if not users and not user:
            return jsonify(NO_PERMISSION_403), 403

        if user["sub"] == payload["sub"]:
            # Create a storage client
            storage_client = storage.Client()
            bucket = storage_client.get_bucket(AVATAR_BUCKET)

            # Updates file name to User' ID
            file_obj.filename = str(user_id) + ".png"

            blob = bucket.blob(file_obj.filename)
            # Position the file_obj to its beginning
            file_obj.seek(0)
            # Upload the file into Cloud Storage
            blob.upload_from_file(file_obj)

            # Adds avatar to user
            user["avatar_url"] = self_url
            datastore_client.put(user)

            return jsonify({"avatar_url": self_url}), 200  # OK

        else:
            return jsonify(NO_PERMISSION_403), 403

    else:
        return jsonify(UNAUTHORIZED_401), 401


@app.route("/" + USERS + "/<int:user_id>" + "/" + AVATAR, methods=["GET"])
def get_user_avatar(user_id):
    """Returns avatar for a user if JWT is owned by the user. If JWT is
    missing or invalid a 401 status code is returned. If the JWT is valid,
    but doesn’t belong to the user whose ID is provided, a 403 status code
    is returned. If the JWT is valid and belongs to the user but the user
    does not have an avatar, a 404 code is returned."""

    file_name = str(user_id) + ".png"

    # Check if a jwt is provided
    if "Authorization" in request.headers:
        payload = verify_jwt(request)

    else:
        payload = None

    # Gets user data matching the provided user_id
    user = get_user_helper(user_id)

    if payload and "code" not in payload:
        query = datastore_client.query(kind=USERS)
        query.add_filter("sub", "=", payload["sub"])
        users = list(query.fetch())
        # Returns a 403 code if the JWT is valid, but the user doesn’t exist..
        if not users and not user:
            return jsonify(NO_PERMISSION_403), 403

        if user["sub"] == payload["sub"]:
            storage_client = storage.Client()
            bucket = storage_client.get_bucket(AVATAR_BUCKET)
            # Create a blob with the given file name
            blob = bucket.blob(file_name)
            if blob.exists():
                # Create a file object in memory using Python io package
                file_obj = io.BytesIO()
                # Download the file from Cloud Storage to the file_obj variable
                blob.download_to_file(file_obj)
                # Position the file_obj to its beginning
                file_obj.seek(0)
                # Send the object as a file in the response with the correct MIME type and file name
                return send_file(file_obj, mimetype="image/x-png", download_name=file_name), 200  # OK
            else:
                return jsonify(ERROR_NOT_FOUND_404), 404

        else:
            return jsonify(NO_PERMISSION_403), 403

    else:
        return jsonify(UNAUTHORIZED_401), 401


@app.route("/" + USERS + "/<int:user_id>" + "/" + AVATAR, methods=["DELETE"])
def delete_user_avatar(user_id):
    """Deletes an avatar for a user if JWT is owned by the user. If JWT is
    missing or invalid a 401 status code is returned. If the JWT is valid,
    but doesn’t belong to the user whose ID is provided, a 403 status code
    is returned. If the JWT is valid and belongs to the user but the user
    does not have an avatar, a 404 code is returned."""

    file_name = str(user_id) + ".png"

    # Check if a jwt is provided
    if "Authorization" in request.headers:
        payload = verify_jwt(request)

    else:
        payload = None

    # Gets user data matching the provided user_id
    user = get_user_helper(user_id)

    if payload and "code" not in payload:
        query = datastore_client.query(kind=USERS)
        query.add_filter("sub", "=", payload["sub"])
        users = list(query.fetch())
        # Returns a 403 code if the JWT is valid, but the user doesn’t exist..
        if not users and not user:
            return jsonify(NO_PERMISSION_403), 403

        if user["sub"] == payload["sub"]:
            storage_client = storage.Client()
            bucket = storage_client.get_bucket(AVATAR_BUCKET)

            blob = bucket.blob(file_name)
            if blob.exists():
                user.pop("avatar_url", None)
                datastore_client.put(user)

                # Delete the file from Cloud Storage
                blob.delete()
                return "", 204
            else:
                return jsonify(ERROR_NOT_FOUND_404), 404

        else:
            return jsonify(NO_PERMISSION_403), 403

    else:
        return jsonify(UNAUTHORIZED_401), 401


@app.route("/" + COURSES, methods=["POST"])
def create_courses():
    """Creates a course if JWT is owned by admin. If any of the required
    attributes is missing or instructor value is invalid, a 400 code is
    returned. If JWT is missing or invalid a 401 status code is returned. If
    the JWT is valid, but doesn’t belong to an admin, a 403 status code is
    returned."""

    # Gets JSON object from request body
    courses_data = request.get_json()
    if not courses_data:
        return jsonify(ERROR_INVALID_400), 400

    # Gets URL from request
    self_url = request.base_url

    not_provided = check_courses_required_attributes(courses_data)

    # Check if a jwt is provided
    if "Authorization" in request.headers:
        payload = verify_jwt(request)

    else:
        payload = None

    if payload and "code" not in payload:
        query = datastore_client.query(kind=USERS)
        query.add_filter("sub", "=", payload["sub"])
        users = list(query.fetch())

        # Returns a 403 code if the JWT is valid, but the user doesn’t exist..
        if not users:
            return jsonify(NO_PERMISSION_403), 403

        if users[0]["role"] == "admin":
            instructor_id = courses_data["instructor_id"]
            provided_instructor = get_user_helper(instructor_id)

            # Returns 400 code if any attribute is missing.
            if not_provided or provided_instructor["role"] != "instructor":
                return jsonify(ERROR_INVALID_400), 400  # Bad Request

            # Creates course
            new_course = datastore.Entity(key=datastore_client.key(COURSES))
            new_course.update(courses_data)
            datastore_client.put(new_course)

            # Adds newly generated id to the JSON object
            course_id = new_course.key.id
            courses_data["id"] = course_id

            courses_data["self"] = self_url + "/" + str(course_id)

            return jsonify(courses_data), 201  # Created

        else:
            return jsonify(NO_PERMISSION_403), 403

    else:
        return jsonify(UNAUTHORIZED_401), 401


def check_courses_required_attributes(courses_data):
    """Receives data from request body and verifies that all required
    attributes are provided."""
    required_attributes = ["subject", "number", "title", "term", "instructor_id"]
    not_provided = [attribute for attribute in required_attributes if attribute not in courses_data]

    return not_provided


@app.route("/" + COURSES, methods=["GET"])
def get_all_courses():
    """Returns all courses stored in the database with pagination and a 200
    status code."""

    # Gets URL from request
    self_url = request.base_url

    # Gets offset and limit arguments from request
    offset = request.args.get("offset", 0, type=int)
    limit = request.args.get("limit", 3, type=int)

    courses_query = datastore_client.query(kind=COURSES)
    courses_query.order = ["subject"]

    all_courses_iterator = courses_query.fetch(limit=limit, offset=offset)
    all_courses_pages = list(all_courses_iterator)

    courses = []
    for row in all_courses_pages:
        # Turn row into a dictionary
        course = dict(row)
        course["id"] = row.key.id
        course["self"] = self_url + "/" + str(course["id"])
        courses.append(course)

    courses_list = {}
    courses_list["courses"] = courses
    courses_list["next"] = self_url + f"?limit=3&offset={offset+3}"

    return jsonify(courses_list), 200  # OK


@app.route("/" + COURSES + "/<int:course_id>", methods=["GET"])
def get_course(course_id):
    """Returns a course stored in the database that match course_id with a 200
    status code."""

    # Gets URL from request
    self_url = request.base_url

    # Gets course data matching the provided course_id
    course = get_course_helper(course_id)

    # Returns a 404 code if the course does not exists.
    if not course:
        return jsonify(ERROR_NOT_FOUND_404), 404  # Not Found

    else:
        course["id"] = course.key.id
        course["self"] = self_url
        return jsonify(course), 200  # OK


@app.route("/" + COURSES + "/<int:course_id>", methods=["PUT"])
def update_course(course_id):
    """Updates a course stored in the database that match course_id for a user
    with admin JWT and with a 200 status code. If instructor value is invalid,
    a 400 code is returned. If JWT is missing or invalid a 401 status code is
    returned. If the course does not exist or JWT is valid, but doesn’t belong
    to an admin, a 403 status code is returned."""

    course_data = request.get_json()
    if not course_data:
        return jsonify(ERROR_INVALID_400), 400

    # Gets URL from request
    self_url = request.base_url

    # Gets course data matching the provided course_id
    course = get_course_helper(course_id)

    # Check if a jwt is provided
    if "Authorization" in request.headers:
        payload = verify_jwt(request)

    else:
        payload = None

    if payload and "code" not in payload:
        query = datastore_client.query(kind=USERS)
        query.add_filter("sub", "=", payload["sub"])
        users = list(query.fetch())

        # Returns a 403 code if the JWT is valid, but the user doesn’t exist..
        if not users or not course:
            return jsonify(NO_PERMISSION_403), 403

        if users[0]["role"] == "admin":
            for update_key, update_value in course_data.items():
                if update_key == "instructor_id":
                    user = get_user_helper(update_value)
                    if not user or user["role"] != "instructor":
                        return jsonify(ERROR_INVALID_400), 400

                course[update_key] = update_value

            datastore_client.put(course)

            updated_course = get_course_helper(course_id)
            # Adds id and url to updated course to the JSON object
            course_id = course.key.id
            updated_course["id"] = course_id
            updated_course["self"] = self_url

            return jsonify(updated_course), 200  # OK

        else:
            return jsonify(NO_PERMISSION_403), 403

    else:
        return jsonify(UNAUTHORIZED_401), 401


@app.route("/" + COURSES + "/<int:course_id>", methods=["DELETE"])
def delete_course(course_id):
    """Deletes a course stored in the database that match course_id for a user
    with admin JWT with a 200 status code. If JWT is missing or invalid a 401
    status code is returned. If the course does not exist or JWT is valid, but
    doesn’t belong to an admin, a 403 status code is returned."""

    # Gets course data matching the provided course_id
    course = get_course_helper(course_id)

    # Check if a jwt is provided
    if "Authorization" in request.headers:
        payload = verify_jwt(request)

    else:
        payload = None

    if payload and "code" not in payload:
        query = datastore_client.query(kind=USERS)
        query.add_filter("sub", "=", payload["sub"])
        users = list(query.fetch())

        # Returns a 403 code if the JWT is valid, but the user doesn’t exist..
        if not users or not course:
            return jsonify(NO_PERMISSION_403), 403

        if users[0]["role"] == "admin":
            # removes the course from users
            delete_course_helper(course_id)

            datastore_client.delete(course.key)
            return "", 204  # No Content

        else:
            return jsonify(NO_PERMISSION_403), 403

    else:
        return jsonify(UNAUTHORIZED_401), 401


def get_course_helper(course_id):
    """Returns the course data matching the provided course_id. Otherwise,
    returns None."""
    key = datastore_client.key(COURSES, course_id)
    return datastore_client.get(key)


@app.route("/" + COURSES + "/<int:course_id>" + "/" + STUDENTS, methods=["PATCH"])
def update_enrollment(course_id):
    """Enrolls and disenroll users listed in the body from a course and
    returns a 200 status code. If JWT is missing or invalid a 401 status code
    is returned. If the course does not exist or JWT is valid, but doesn’t
    belong to an admin or instructor, a 403 status code is returned. If the
    enrollment data is invalid, a 409 code is returned."""

    enrollment_data = request.get_json()
    if not enrollment_data:
        return jsonify(ERROR_INVALID_409), 409
    not_provided = check_enrollment_attributes(enrollment_data)

    # Check if a jwt is provided
    if "Authorization" in request.headers:
        payload = verify_jwt(request)

    else:
        payload = None

    course = get_course_helper(course_id)

    if payload and "code" not in payload and course is not None:
        query = datastore_client.query(kind=USERS)
        query.add_filter("sub", "=", payload["sub"])
        users = list(query.fetch())

        # Returns a 403 code if the JWT is valid, but the user doesn’t exist..
        if not users:
            return jsonify(NO_PERMISSION_403), 403

        if users[0]["role"] == "admin" or (users[0]["role"] == "instructor" and course_id in users[0]["courses"]):

            if not_provided:
                return jsonify(ERROR_INVALID_409), 409  # Unauthorized

            add_to_course = enrollment_data["add"]
            remove_from_course = enrollment_data["remove"]

            if add_to_course and remove_from_course:
                common_value = update_enrollment_helper(add_to_course, remove_from_course)
                if common_value:
                    return jsonify(ERROR_INVALID_409), 409  # Unauthorized

            if add_to_course or remove_from_course:
                if add_to_course:
                    for user_id in add_to_course:
                        # Gets user data matching the provided user_id
                        user = get_user_helper(user_id)
                        if not user or user["role"] != "student":
                            return jsonify(ERROR_INVALID_409), 409  # Unauthorized

                if remove_from_course:
                    for user_id in remove_from_course:
                        # Gets user data matching the provided user_id
                        user = get_user_helper(user_id)
                        if not user or user["role"] != "student":
                            return jsonify(ERROR_INVALID_409), 409  # Unauthorized

            if add_to_course:
                # Adds course to user
                for user_id in add_to_course:
                    # Gets user data matching the provided user_id
                    user = get_user_helper(user_id)
                    if user:
                        current_courses = user["courses"]
                        if course_id not in current_courses:
                            user["courses"].append(course_id)
                            datastore_client.put(user)

            if remove_from_course:
                # removes course from user
                for user_id in remove_from_course:
                    # Gets user data matching the provided user_id
                    user = get_user_helper(user_id)
                    if user:
                        current_courses = user["courses"]
                        if course_id in current_courses:
                            user["courses"].remove(course_id)
                            datastore_client.put(user)

            return "", 200  # OK

        else:
            return jsonify(NO_PERMISSION_403), 403

    else:
        return jsonify(UNAUTHORIZED_401), 401


def update_enrollment_helper(add_to_course, remove_from_course):
    """Checks if user in add_to_course are not in remove_from_course."""

    not_provided = [add_user for add_user in add_to_course if add_user in remove_from_course]

    return not_provided


def delete_course_helper(course_id):
    """Removes the course matching the course_id from users."""

    query = datastore_client.query(kind=USERS)
    query.add_filter("courses", "=", course_id)
    users = list(query.fetch())

    for user in users:
        user["courses"].remove(course_id)
        datastore_client.put(user)


@app.route("/" + COURSES + "/<int:course_id>" + "/" + STUDENTS, methods=["GET"])
def get_enrollment(course_id):
    """Returns enrollement for a course for admin or instructor JWT with a 200
    status code. If JWT is missing or invalid a 401 status code is returned.
    If the course does not exist or JWT is valid, but doesn’tmbelong to an
    admin or instructor of the course, a 403 status code is returned."""

    # Check if a jwt is provided
    if "Authorization" in request.headers:
        payload = verify_jwt(request)

    else:
        payload = None

    course = get_course_helper(course_id)

    if payload and "code" not in payload:
        query = datastore_client.query(kind=USERS)
        query.add_filter("sub", "=", payload["sub"])
        users = list(query.fetch())

        # Returns a 403 code if the JWT is valid, but the user doesn’t exist..
        if not users or course is None:
            return jsonify(NO_PERMISSION_403), 403

        if users[0]["role"] == "admin" or (users[0]["role"] == "instructor" and course_id in users[0]["courses"]):

            query = datastore_client.query(kind="users")
            query.add_filter("role", "=", "student")
            query.add_filter("courses", "=", course_id)

            students = list(query.fetch())
            enrolled_students = []
            for user in students:
                enrolled_students.append(user.key.id)

            return enrolled_students, 200  # OK

        else:
            return jsonify(NO_PERMISSION_403), 403

    else:
        return jsonify(UNAUTHORIZED_401), 401


def check_enrollment_attributes(enrollment_data):
    """Receives data from request body and verifies that all required
    attributes are provided."""
    required_attributes = ["add", "remove"]
    not_provided = [attribute for attribute in required_attributes if attribute not in enrollment_data]

    return not_provided


# Decode the JWT supplied in the Authorization header
@app.route("/decode", methods=["GET"])
def decode_jwt():
    payload = verify_jwt(request)
    return payload


# Generate a JWT from the Auth0 domain and return it
# Request: JSON body with 2 properties with "username" and "password"
#       of a user registered with this Auth0 domain
# Response: JSON with the JWT as the value of the property id_token
@app.route("/" + USERS + "/login", methods=["POST"])
def login_user():
    content = request.get_json()
    if not content:
        return jsonify(ERROR_INVALID_400), 400

    # Checks required attributes
    not_provided = check_login_user_attributes_(content)

    # Returns 400 code if any attribute is missing.
    if not_provided:
        return jsonify(ERROR_INVALID_400), 400  # Bad Request

    username = content["username"]
    password = content["password"]
    body = {
        "grant_type": "password",
        "username": username,
        "password": password,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
    }
    headers = {"content-type": "application/json"}
    url = "https://" + DOMAIN + "/oauth/token"
    r = requests.post(url, json=body, headers=headers)
    r = r.json()

    if "error" in r:
        if "Wrong email or password." == r["error_description"]:
            return jsonify(UNAUTHORIZED_401), 401  # Unauthorized

    response_token_only = {}
    # Adds key "id_token" with value of "token"
    response_token_only["token"] = r["id_token"]

    return jsonify(response_token_only), 200, {"Content-Type": "application/json"}


def check_login_user_attributes_(login_user_data):
    """Receives data from request body and verifies that all required
    attributes are provided."""
    required_attributes = ["username", "password"]
    not_provided = [attribute for attribute in required_attributes if attribute not in login_user_data]

    return not_provided

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080, debug=True)
