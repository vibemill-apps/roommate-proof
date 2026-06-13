import os
from datetime import datetime, date
from flask import Flask, render_template, redirect, url_for, flash, request, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask_wtf import FlaskForm
from wtforms import StringField, TextAreaField, DateField, SelectField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Length, EqualTo
import uuid

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-secret-key')
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'sqlite:///roommate.db')
app.config['UPLOAD_FOLDER'] = os.path.join('static', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# ---------- MODELS ----------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def __repr__(self):
        return f'<User {self.username}>'

class Task(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, default='')
    due_date = db.Column(db.Date, nullable=True)
    status = db.Column(db.String(20), default='pending')  # pending, completed, verified, disputed
    photo_path = db.Column(db.String(300), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    creator_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    assigned_to = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)

    creator = db.relationship('User', foreign_keys=[creator_id], backref='created_tasks')
    assignee = db.relationship('User', foreign_keys=[assigned_to], backref='assigned_tasks')

    def __repr__(self):
        return f'<Task {self.title}>'

# ---------- FORMS ----------
class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')

class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=3, max=80)])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=6, max=200)])
    confirm = PasswordField('Confirm Password', validators=[DataRequired(), EqualTo('password', 'Passwords must match')])
    submit = SubmitField('Register')

class TaskForm(FlaskForm):
    title = StringField('Task Title', validators=[DataRequired(), Length(max=200)])
    description = TextAreaField('Description')
    due_date = DateField('Due Date', format='%Y-%m-%d')
    assigned_to = SelectField('Assign to', coerce=int)
    submit = SubmitField('Add Task')

# ---------- LOGIN MANAGER ----------
@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

# ---------- ROUTES ----------
@app.route('/')
@login_required
def index():
    tasks = Task.query.order_by(Task.created_at.desc()).all()
    form = TaskForm()
    users = User.query.all()
    form.assigned_to.choices = [(u.id, u.username) for u in users]
    return render_template('index.html', tasks=tasks, form=form)

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    form = RegistrationForm()
    if form.validate_on_submit():
        existing = User.query.filter_by(username=form.username.data).first()
        if existing:
            flash('Username already taken', 'danger')
            return render_template('auth.html', form=form, title='Register')
        user = User(username=form.username.data)
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()
        flash('Account created! Please login.', 'success')
        return redirect(url_for('login'))
    return render_template('auth.html', form=form, title='Register')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        if user and user.check_password(form.password.data):
            login_user(user)
            flash('Logged in successfully', 'success')
            next_page = request.args.get('next')
            return redirect(next_page or url_for('index'))
        flash('Invalid username or password', 'danger')
    return render_template('auth.html', form=form, title='Login')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out', 'info')
    return redirect(url_for('login'))

@app.route('/add', methods=['POST'])
@login_required
def add_task():
    form = TaskForm()
    users = User.query.all()
    form.assigned_to.choices = [(u.id, u.username) for u in users]
    if form.validate_on_submit():
        task = Task(
            title=form.title.data,
            description=form.description.data,
            due_date=form.due_date.data,
            assigned_to=form.assigned_to.data,
            creator_id=current_user.id
        )
        db.session.add(task)
        db.session.commit()
        flash('Task added!', 'success')
    else:
        for field, errors in form.errors.items():
            for error in errors:
                flash(f'{field}: {error}', 'danger')
    return redirect(url_for('index'))

@app.route('/complete/<int:task_id>', methods=['POST'])
@login_required
def complete_task(task_id):
    task = db.session.get(Task, task_id)
    if not task:
        abort(404)
    if current_user.id != task.assigned_to and current_user.id != task.creator_id:
        flash('You are not allowed to complete this task', 'danger')
        return redirect(url_for('index'))
    if 'photo' not in request.files:
        flash('Photo proof is required to complete a task', 'danger')
        return redirect(url_for('index'))
    file = request.files['photo']
    if file.filename == '' or not allowed_file(file.filename):
        flash('Invalid photo file. Please upload an image.', 'danger')
        return redirect(url_for('index'))
    filename = secure_filename(f"{uuid.uuid4()}_{file.filename}")
    file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
    task.photo_path = filename
    task.status = 'completed'
    db.session.commit()
    flash('Task marked as completed. Awaiting verification.', 'success')
    return redirect(url_for('index'))

@app.route('/verify/<int:task_id>', methods=['POST'])
@login_required
def verify_task(task_id):
    task = db.session.get(Task, task_id)
    if not task:
        abort(404)
    if current_user.id == task.assigned_to:
        flash("You can't verify your own task", 'danger')
        return redirect(url_for('index'))
    if task.status != 'completed':
        flash('Task must be completed before verification', 'danger')
        return redirect(url_for('index'))
    task.status = 'verified'
    db.session.commit()
    flash('Task verified!', 'success')
    return redirect(url_for('index'))

@app.route('/dispute/<int:task_id>', methods=['POST'])
@login_required
def dispute_task(task_id):
    task = db.session.get(Task, task_id)
    if not task:
        abort(404)
    if current_user.id == task.assigned_to:
        flash("You can't dispute your own task", 'danger')
        return redirect(url_for('index'))
    if task.status != 'completed':
        flash('Task must be completed before dispute', 'danger')
        return redirect(url_for('index'))
    task.status = 'disputed'
    db.session.commit()
    flash('Task disputed! The assignee can provide a new photo.', 'warning')
    return redirect(url_for('index'))

@app.route('/reopen/<int:task_id>', methods=['POST'])
@login_required
def reopen_task(task_id):
    task = db.session.get(Task, task_id)
    if not task:
        abort(404)
    if current_user.id != task.assigned_to and current_user.id != task.creator_id:
        flash('You are not allowed to reopen this task', 'danger')
        return redirect(url_for('index'))
    task.status = 'pending'
    task.photo_path = None
    db.session.commit()
    flash('Task reopened. Please complete it again with a new photo.', 'info')
    return redirect(url_for('index'))

@app.route('/delete/<int:task_id>', methods=['POST'])
@login_required
def delete_task(task_id):
    task = db.session.get(Task, task_id)
    if not task:
        abort(404)
    if current_user.id != task.assigned_to and current_user.id != task.creator_id:
        flash('You are not allowed to delete this task', 'danger')
        return redirect(url_for('index'))
    # Delete photo if exists
    if task.photo_path:
        photo_path = os.path.join(app.config['UPLOAD_FOLDER'], task.photo_path)
        if os.path.exists(photo_path):
            os.remove(photo_path)
    db.session.delete(task)
    db.session.commit()
    flash('Task deleted.', 'success')
    return redirect(url_for('index'))

# ---------- INIT DB ----------
with app.app_context():
    db.create_all()

# ---------- RUN ----------
if __name__ == '__main__':
    app.run(debug=True)
# not sure why
# recheck this
# tweak
