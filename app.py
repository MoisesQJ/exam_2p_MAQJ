from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
from datetime import datetime
from functools import wraps

# -----------------------
# CONFIGURACIÓN BÁSICA
# -----------------------
app = Flask(__name__)
app.secret_key = 'clave_super_secreta' 
DB_NAME = 'tareas.db'


# -----------------------
# CONEXIÓN A BASE DE DATOS
# -----------------------
def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Crea la base de datos y las tablas si no existen"""
    conn = get_db_connection()

    # Tabla de usuarios
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
    ''')

    # Tabla de tareas
    conn.execute('''
        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT,
            completed INTEGER DEFAULT 0,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        );
    ''')

    conn.commit()
    conn.close()


# Ejecutar al iniciar la app
init_db()


# -----------------------
# DECORADOR PARA RUTAS PROTEGIDAS
# -----------------------
def login_required(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if 'user_id' not in session:
            flash('Debes iniciar sesión primero.')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return wrapped


# -----------------------
# RUTAS DE AUTENTICACIÓN
# -----------------------

@app.route('/register', methods=['GET', 'POST'])
def register():
    """Registro de nuevos usuarios"""
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        if not username or not password:
            flash('Por favor, completa todos los campos.')
            return redirect(url_for('register'))

        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        if user:
            flash('El nombre de usuario ya existe.')
            conn.close()
            return redirect(url_for('register'))

        password_hash = generate_password_hash(password)
        conn.execute(
            'INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)',
            (username, password_hash, datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
        )
        conn.commit()
        conn.close()
        flash('Registro exitoso. Ahora puedes iniciar sesión.')
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Inicio de sesión"""
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        conn.close()

        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            flash(f'Bienvenido, {username}!')
            return redirect(url_for('dashboard'))
        else:
            flash('Usuario o contraseña incorrectos.')
            return redirect(url_for('login'))

    return render_template('login.html')


@app.route('/logout')
def logout():
    """Cierre de sesión"""
    session.clear()
    flash('Sesión cerrada correctamente.')
    return redirect(url_for('login'))


# -----------------------
# RUTAS DE TAREAS
# -----------------------

@app.route('/')
def index():
    """Página principal: muestra todas las tareas (públicas)"""
    conn = get_db_connection()
    tasks = conn.execute('SELECT * FROM tasks').fetchall()
    conn.close()
    return render_template('index.html', tasks=tasks)


@app.route('/dashboard', methods=['GET', 'POST'])
@login_required
def dashboard():
    """Panel personal para gestionar tareas"""
    user_id = session['user_id']
    conn = get_db_connection()

    if request.method == 'POST':
        title = request.form['title']
        description = request.form['description']

        if not title:
            flash('El título es obligatorio.')
        else:
            conn.execute(
                'INSERT INTO tasks (title, description, user_id, created_at) VALUES (?, ?, ?, ?)',
                (title, description, user_id, datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
            )
            conn.commit()
            flash('Tarea creada correctamente.')

    tasks = conn.execute('SELECT * FROM tasks WHERE user_id = ?', (user_id,)).fetchall()
    conn.close()
    return render_template('dashboard.html', tasks=tasks)


@app.route('/edit/<int:task_id>', methods=['GET', 'POST'])
@login_required
def edit_task(task_id):
    """Editar una tarea existente"""
    conn = get_db_connection()
    task = conn.execute('SELECT * FROM tasks WHERE id = ?', (task_id,)).fetchone()

    if not task:
        flash('Tarea no encontrada.')
        conn.close()
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        title = request.form['title']
        description = request.form['description']
        completed = 1 if 'completed' in request.form else 0

        conn.execute(
            'UPDATE tasks SET title=?, description=?, completed=? WHERE id=?',
            (title, description, completed, task_id)
        )
        conn.commit()
        conn.close()
        flash('Tarea actualizada correctamente.')
        return redirect(url_for('dashboard'))

    conn.close()
    return render_template('edit_task.html', task=task)


@app.route('/delete/<int:task_id>')
@login_required
def delete_task(task_id):
    """Eliminar una tarea"""
    conn = get_db_connection()
    conn.execute('DELETE FROM tasks WHERE id = ?', (task_id,))
    conn.commit()
    conn.close()
    flash('Tarea eliminada correctamente.')
    return redirect(url_for('dashboard'))


# -----------------------
# EJECUCIÓN DE LA APLICACIÓN
# -----------------------
if __name__ == '__main__':
    app.run(debug=True)
