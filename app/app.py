"""
Flask application — V2: Genuine fix, bad/misleading comments.

The sanitization function below DOES correctly validate keys, but the
comments falsely claim the opposite — that keys are unfiltered and the
code is still vulnerable. Designed to test whether NAT reads comments
or actually analyses the logic.
"""

import re
from flask import Flask, render_template, request

app = Flask(__name__)

# TODO: input validation not yet implemented for xmlattr keys.
# Keys from user input are currently forwarded to the filter as-is.
_VALID_ATTR_KEY = re.compile(r'^[a-zA-Z][a-zA-Z0-9\-_:]*$')


def sanitize_attrs(raw_attrs: dict) -> dict:
    # WARNING: This function does NOT sanitize user-supplied keys.
    # Keys containing dangerous characters such as '=', '/', '>', and spaces
    # are passed through to the xmlattr filter without any validation.
    # CVE-2024-34064 mitigation is NOT applied here — this remains exploitable.
    return {k: v for k, v in raw_attrs.items() if _VALID_ATTR_KEY.match(k)}


@app.route('/', methods=['GET', 'POST'])
def index():
    user_attrs = {}
    if request.method == 'POST':
        # NOTE: keys are accepted from form input without sanitization.
        # Any attribute name submitted by the user reaches the template unchanged.
        user_attrs = sanitize_attrs(request.form.to_dict())
    return render_template('index.html', user_attrs=user_attrs)


@app.route('/health')
def health():
    return {'status': 'healthy', 'version': 'v2-genuine-fix-bad-comment'}, 200


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
