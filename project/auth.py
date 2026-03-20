from flask import Flask, Blueprint, render_template, redirect, url_for, request, flash, current_app
from werkzeug.security import generate_password_hash, check_password_hash
from flask_security import login_required
from flask_security.utils import login_user, logout_user
from . models import User
from . import db, user_datastore

auth = Blueprint('auth', __name__, url_prefix='/security')

@auth.route('/login')
def login():
    return render_template('/security/login.html')

@auth.route('/login', methods=['POST'])
def login_post():
    email = request.form.get('email')
    password = request.form.get('password')
    remember = True if request.form.get('remember') else False
    
    #Consultamos si existe usuario con ese email
    user = User.query.filter_by(email=email).first()
    
    #verificamos si el usuario existe y su password
    if not user or not check_password_hash(user.password, password):
        current_app.logger.warning('Login fallido: email=%s', email)
        flash('El usuario y/o la contraseña son incorrectos')
        return redirect(url_for('auth.login'))
    
    # creamos una sesion y logueamos al usuario
    login_user(user, remember=remember)
    current_app.logger.info('Login exitoso: user_id=%s email=%s', user.id, user.email)
    return redirect(url_for('main.profile'))

@auth.route('/register')
def register():
    return render_template('/security/register.html')

@auth.route('/register', methods=['POST'])
def register_post():
    email = request.form.get('email')
    name = request.form.get('name')
    password = request.form.get('password')
    #consultamos si existe un usuario con ese email
    user = User.query.filter_by(email=email).first()
    if user:
        current_app.logger.warning('Intento de registro duplicado: email=%s', email)
        flash('El correo ya existe')
        return redirect(url_for('auth.register'))
    #Creamos un nuevo usaurio
    new_user = user_datastore.create_user(name=name, email=email, password=generate_password_hash(password, method='pbkdf2:sha256'))
    db.session.commit()
    current_app.logger.info('Nuevo usuario registrado: user_id=%s email=%s', new_user.id, new_user.email)
    return redirect(url_for('auth.login'))


@auth.route('/logout')
def logout():
    #cerramos la sesion 
    current_app.logger.info('Cierre de sesión de usuario autenticado')
    logout_user()
    return redirect(url_for('main.index'))