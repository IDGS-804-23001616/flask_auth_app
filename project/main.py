from flask import Blueprint, render_template
from flask_security import login_required, current_user
from flask_security.decorators import roles_required

from . import db

main = Blueprint('main', __name__)

#definimos la ruta principal /
@main.route('/')
def index():
    return render_template('index.html')

#definimos la ruta de la pagina /profile
@main.route('/profile')
@login_required
@roles_required('admin')
def profile():
    return render_template('profile.html', full_name=current_user.name)

