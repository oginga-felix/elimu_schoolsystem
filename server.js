require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const compression = require('compression');
const rateLimit = require('express-rate-limit');

const app = express();
app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ limit: '10mb', extended: true }));

// Security headers
app.use(helmet());

// Compress responses
app.use(compression());

// Rate limiting — prevent brute force
const limiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 100, // max 100 requests per 15 min
    message: { error: 'Too many requests. Please try again later.' }
});
app.use('/api/', limiter);

// Stricter limit for login
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    message: { error: 'Too many login attempts. Please try again in 15 minutes.' }
});
app.use('/api/login', loginLimiter);
app.use('/api/student/login', loginLimiter);

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
pool.connect((err) => {
    if (err) console.error('❌ Database connection failed:', err.message);
    else console.log('✅ Database connected!');
});

// Input sanitizer
function sanitize(obj) {
    const clean = {};
    for (const key in obj) {
        clean[key] = typeof obj[key] === 'string' ? obj[key].trim() : obj[key];
    }
    return clean;
}

const levelClasses = {
    primary: ['PP1','PP2','Grade 1','Grade 2','Grade 3','Grade 4','Grade 5','Grade 6'],
    junior_secondary: ['Grade 7','Grade 8','Grade 9'],
    senior_secondary: ['Grade 10','Grade 11','Grade 12','Form 1','Form 2','Form 3','Form 4'],
    university: ['Year 1','Year 2','Year 3','Year 4','Year 5','Year 6'],
    tvet: ['Module 1','Module 2','Module 3','Module 4','Certificate I','Certificate II','Diploma I','Diploma II'],
    college: ['Certificate 1','Certificate 2','Diploma 1','Diploma 2','Diploma 3']
};

const higherLevels = ['university', 'tvet', 'college'];

// ── REGISTER ──
app.post('/api/register', async (req, res) => {
    const { schoolName, fullName, email, password, educationLevel } = req.body;
    try {
        const schoolRes = await pool.query(
            'INSERT INTO schools (school_name, education_level) VALUES ($1, $2) RETURNING id',
            [schoolName, educationLevel]
        );
        const schoolId = schoolRes.rows[0].id;
        const hashedPassword = await bcrypt.hash(password, 10);
        await pool.query(
            'INSERT INTO users (school_id, full_name, email, password_hash, role) VALUES ($1, $2, $3, $4, $5)',
            [schoolId, fullName, email, hashedPassword, 'admin']
        );
        res.status(201).json({ message: 'School registered successfully!' });
    } catch (err) {
        console.error('Register error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

// ── ADMIN LOGIN ──
app.post('/api/login', async (req, res) => {
    const { email, password } = req.body;
    try {
        const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
        if (result.rows.length === 0) return res.status(400).json({ error: 'User not found.' });
        const user = result.rows[0];
        const isMatch = await bcrypt.compare(password, user.password_hash);
        if (!isMatch) return res.status(400).json({ error: 'Wrong password.' });
        const schoolResult = await pool.query('SELECT * FROM schools WHERE id = $1', [user.school_id]);
        const school = schoolResult.rows[0];
        const token = jwt.sign(
            { id: user.id, school_id: user.school_id, role: user.role },
            process.env.JWT_SECRET,
            { expiresIn: '7d' }
        );
        res.json({ token, role: user.role, educationLevel: school.education_level, schoolName: school.school_name });
    } catch (err) {
        console.error('Login error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

// ── STUDENT LOGIN ──
app.post('/api/student/login', async (req, res) => {
    const { admissionNumber, password } = req.body;
    try {
        const result = await pool.query('SELECT * FROM students WHERE admission_number = $1', [admissionNumber]);
        if (result.rows.length === 0) return res.status(400).json({ error: 'Student not found.' });
        const student = result.rows[0];
        if (!student.password_hash) return res.status(400).json({ error: 'Portal access not set up. Contact admin.' });
        const isMatch = await bcrypt.compare(password, student.password_hash);
        if (!isMatch) return res.status(400).json({ error: 'Wrong password.' });
        const schoolResult = await pool.query('SELECT * FROM schools WHERE id = $1', [student.school_id]);
        const school = schoolResult.rows[0];
        const token = jwt.sign(
            { id: student.id, school_id: student.school_id, role: 'student' },
            process.env.JWT_SECRET,
            { expiresIn: '7d' }
        );
        const { password_hash, ...safeStudent } = student;
        res.json({ token, student: safeStudent, schoolName: school.school_name, educationLevel: school.education_level });
    } catch (err) {
        console.error('Student login error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

// ── STUDENT PORTAL — Set Password ──
app.post('/api/students/:id/set-password', async (req, res) => {
    const token = req.header('x-auth-token');
    const { password } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const hashedPassword = await bcrypt.hash(password, 10);
        await pool.query(
            'UPDATE students SET password_hash = $1 WHERE id = $2 AND school_id = $3',
            [hashedPassword, req.params.id, decoded.school_id]
        );
        res.json({ message: 'Student portal password set.' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ── STUDENT PORTAL — Get Profile ──
app.get('/api/student/profile', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        if (decoded.role !== 'student') return res.status(403).json({ error: 'Access denied.' });
        const result = await pool.query(
            `SELECT s.id, s.full_name, s.admission_number, s.grade_level, s.gender,
                    s.status, s.email, s.phone, s.parent_contact, s.created_at,
                    s.passport_photo, s.year_of_study,
                    p.full_name AS parent_name, p.relationship, p.phone AS parent_phone
             FROM students s
             LEFT JOIN parents p ON p.student_id = s.id
             WHERE s.id = $1`,
            [decoded.id]
        );
        res.json(result.rows[0]);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

// ── STUDENT PORTAL — Update Profile ──
app.put('/api/student/profile', async (req, res) => {
    const token = req.header('x-auth-token');
    const { email, phone, passportPhoto } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        if (decoded.role !== 'student') return res.status(403).json({ error: 'Access denied.' });
        await pool.query(
            'UPDATE students SET email = $1, phone = $2, passport_photo = $3, updated_at = NOW() WHERE id = $4',
            [email || null, phone || null, passportPhoto || null, decoded.id]
        );
        res.json({ message: 'Profile updated.' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ── STUDENT PORTAL — Get Units ──
app.get('/api/student/units', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        if (decoded.role !== 'student') return res.status(403).json({ error: 'Access denied.' });
        const student = await pool.query('SELECT grade_level FROM students WHERE id = $1', [decoded.id]);
        const gradeLevel = student.rows[0].grade_level;
        const result = await pool.query(
            `SELECT s.*, t.full_name AS teacher_name
             FROM subjects s
             LEFT JOIN teachers t ON s.teacher_id = t.id
             WHERE s.school_id = $1 AND s.class_name = $2
             ORDER BY s.subject_name`,
            [decoded.school_id, gradeLevel]
        );
        res.json(result.rows);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

// ── STUDENT PORTAL — Semester Registration ──
app.post('/api/student/register-semester', async (req, res) => {
    const token = req.header('x-auth-token');
    const { semester, academicYear, unitsRegistered } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        if (decoded.role !== 'student') return res.status(403).json({ error: 'Access denied.' });
        const existing = await pool.query(
            'SELECT id FROM semester_registrations WHERE student_id = $1 AND semester = $2 AND academic_year = $3',
            [decoded.id, semester, academicYear]
        );
        if (existing.rows.length > 0) return res.status(400).json({ error: 'Already registered for this semester.' });
        const result = await pool.query(
            `INSERT INTO semester_registrations (school_id, student_id, semester, academic_year, units_registered, status)
             VALUES ($1, $2, $3, $4, $5, 'pending') RETURNING *`,
            [decoded.school_id, decoded.id, semester, academicYear, unitsRegistered]
        );
        res.status(201).json(result.rows[0]);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ── STUDENT PORTAL — Get Registrations ──
app.get('/api/student/registrations', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        if (decoded.role !== 'student') return res.status(403).json({ error: 'Access denied.' });
        const result = await pool.query(
            'SELECT * FROM semester_registrations WHERE student_id = $1 ORDER BY created_at DESC',
            [decoded.id]
        );
        res.json(result.rows);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

// ── STUDENT PORTAL — Get Results ──
app.get('/api/student/results', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        if (decoded.role !== 'student') return res.status(403).json({ error: 'Access denied.' });
        const result = await pool.query(
            'SELECT * FROM results WHERE student_id = $1 ORDER BY academic_year DESC, created_at DESC',
            [decoded.id]
        );
        res.json(result.rows);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

// ── GET SCHOOL INFO ──
app.get('/api/school', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const result = await pool.query('SELECT * FROM schools WHERE id = $1', [decoded.school_id]);
        res.json(result.rows[0]);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

// ── STUDENTS ──
app.get('/api/students', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const { search, status, grade_level } = req.query;
        let query = `SELECT s.*, p.full_name AS parent_name, p.phone AS parent_phone
                     FROM students s
                     LEFT JOIN parents p ON p.student_id = s.id
                     WHERE s.school_id = $1`;
        const params = [decoded.school_id];
        if (status) { params.push(status); query += ` AND s.status = $${params.length}`; }
        if (grade_level) { params.push(grade_level); query += ` AND s.grade_level = $${params.length}`; }
        if (search) {
            params.push(`%${search}%`);
            query += ` AND (s.full_name ILIKE $${params.length} OR s.admission_number ILIKE $${params.length})`;
        }
        query += ' ORDER BY s.created_at DESC';
        const result = await pool.query(query, params);
        res.json(result.rows);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

app.get('/api/students/:id', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const result = await pool.query(
            `SELECT s.*, p.full_name AS parent_name, p.phone AS parent_phone,
                    p.email AS parent_email, p.relationship
             FROM students s
             LEFT JOIN parents p ON p.student_id = s.id
             WHERE s.id = $1 AND s.school_id = $2`,
            [req.params.id, decoded.school_id]
        );
        if (result.rows.length === 0) return res.status(404).json({ error: 'Student not found.' });
        res.json(result.rows[0]);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

app.post('/api/students', async (req, res) => {
    const token = req.header('x-auth-token');
    const { fullName, gradeLevel, parentContact, admissionNumber, gender, parent, yearOfStudy } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const existing = await pool.query('SELECT id FROM students WHERE admission_number = $1', [admissionNumber]);
        if (existing.rows.length > 0) return res.status(400).json({ error: 'Admission number already exists.' });
        const result = await pool.query(
            `INSERT INTO students
                (school_id, full_name, grade_level, parent_contact, gender, admission_number, status, year_of_study)
             VALUES ($1, $2, $3, $4, $5, $6, 'active', $7) RETURNING *`,
            [decoded.school_id, fullName, gradeLevel, parentContact, gender || null, admissionNumber, yearOfStudy || null]
        );
        const student = result.rows[0];
        if (parent && parent.full_name) {
            await pool.query(
                `INSERT INTO parents (school_id, student_id, full_name, phone, email, relationship)
                 VALUES ($1, $2, $3, $4, $5, $6)`,
                [decoded.school_id, student.id, parent.full_name, parent.phone || null, parent.email || null, parent.relationship || 'guardian']
            );
        }
        res.status(201).json(student);
    } catch (err) {
        console.error('Add student error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.put('/api/students/:id', async (req, res) => {
    const token = req.header('x-auth-token');
    const { fullName, gradeLevel, parentContact, gender, yearOfStudy } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const result = await pool.query(
            `UPDATE students SET full_name=$1, grade_level=$2, parent_contact=$3,
                gender=$4, year_of_study=$5, updated_at=NOW()
             WHERE id=$6 AND school_id=$7 RETURNING *`,
            [fullName, gradeLevel, parentContact, gender || null, yearOfStudy || null, req.params.id, decoded.school_id]
        );
        res.json(result.rows[0]);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.patch('/api/students/:id/status', async (req, res) => {
    const token = req.header('x-auth-token');
    const { status } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        await pool.query(
            `UPDATE students SET status=$1, updated_at=NOW() WHERE id=$2 AND school_id=$3`,
            [status, req.params.id, decoded.school_id]
        );
        res.json({ message: `Student status updated to ${status}` });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.delete('/api/students/:id', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        await pool.query('DELETE FROM attendance WHERE student_id = $1', [req.params.id]);
        await pool.query('DELETE FROM grades WHERE student_id = $1', [req.params.id]);
        await pool.query('DELETE FROM results WHERE student_id = $1', [req.params.id]);
        await pool.query('DELETE FROM semester_registrations WHERE student_id = $1', [req.params.id]);
        await pool.query('DELETE FROM parents WHERE student_id = $1', [req.params.id]);
        await pool.query('DELETE FROM students WHERE id = $1 AND school_id = $2', [req.params.id, decoded.school_id]);
        res.json({ message: 'Student deleted.' });
    } catch (err) {
        console.error('Delete student error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

// ── TEACHERS / LECTURERS ──
app.get('/api/teachers', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const result = await pool.query('SELECT * FROM teachers WHERE school_id = $1 ORDER BY created_at DESC', [decoded.school_id]);
        res.json(result.rows);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

app.post('/api/teachers', async (req, res) => {
    const token = req.header('x-auth-token');
    const { fullName, email, subject, phone } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const result = await pool.query(
            'INSERT INTO teachers (school_id, full_name, email, subject, phone) VALUES ($1, $2, $3, $4, $5) RETURNING *',
            [decoded.school_id, fullName, email, subject, phone]
        );
        res.status(201).json(result.rows[0]);
    } catch (err) {
        console.error('Add teacher error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.delete('/api/teachers/:id', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        await pool.query('UPDATE classes SET teacher_id = NULL WHERE teacher_id = $1 AND school_id = $2', [req.params.id, decoded.school_id]);
        await pool.query('DELETE FROM teachers WHERE id = $1 AND school_id = $2', [req.params.id, decoded.school_id]);
        res.json({ message: 'Teacher deleted.' });
    } catch (err) {
        console.error('Delete teacher error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

// ── PARENTS ──
app.get('/api/parents', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const result = await pool.query('SELECT * FROM parents WHERE school_id = $1 ORDER BY created_at DESC', [decoded.school_id]);
        res.json(result.rows);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

app.post('/api/parents', async (req, res) => {
    const token = req.header('x-auth-token');
    const { fullName, email, phone } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const result = await pool.query(
            'INSERT INTO parents (school_id, full_name, email, phone) VALUES ($1, $2, $3, $4) RETURNING *',
            [decoded.school_id, fullName, email, phone]
        );
        res.status(201).json(result.rows[0]);
    } catch (err) {
        console.error('Add parent error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.delete('/api/parents/:id', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        await pool.query('DELETE FROM parents WHERE id = $1 AND school_id = $2', [req.params.id, decoded.school_id]);
        res.json({ message: 'Parent deleted.' });
    } catch (err) {
        console.error('Delete parent error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

// ── STREAMS ──
app.get('/api/streams', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const result = await pool.query('SELECT * FROM streams WHERE school_id = $1 ORDER BY class_name, stream_name', [decoded.school_id]);
        res.json(result.rows);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

app.post('/api/streams', async (req, res) => {
    const token = req.header('x-auth-token');
    const { className, streamName } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const existing = await pool.query(
            'SELECT id FROM streams WHERE school_id = $1 AND class_name = $2 AND stream_name = $3',
            [decoded.school_id, className, streamName]
        );
        if (existing.rows.length > 0) return res.status(400).json({ error: 'Stream already exists.' });
        const result = await pool.query(
            'INSERT INTO streams (school_id, class_name, stream_name) VALUES ($1, $2, $3) RETURNING *',
            [decoded.school_id, className, streamName]
        );
        res.status(201).json(result.rows[0]);
    } catch (err) {
        console.error('Add stream error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.delete('/api/streams/:id', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        await pool.query('DELETE FROM streams WHERE id = $1 AND school_id = $2', [req.params.id, decoded.school_id]);
        res.json({ message: 'Stream deleted.' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ── SUBJECTS / UNITS ──
app.get('/api/subjects', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const { class_name } = req.query;
        let query = `SELECT s.*, t.full_name AS teacher_name
                     FROM subjects s
                     LEFT JOIN teachers t ON s.teacher_id = t.id
                     WHERE s.school_id = $1`;
        const params = [decoded.school_id];
        if (class_name) { params.push(class_name); query += ` AND s.class_name = $${params.length}`; }
        query += ' ORDER BY s.class_name, s.subject_name';
        const result = await pool.query(query, params);
        res.json(result.rows);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

app.post('/api/subjects', async (req, res) => {
    const token = req.header('x-auth-token');
    const { className, subjectName, teacherId, unitCode, semester } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const existing = await pool.query(
            'SELECT id FROM subjects WHERE school_id = $1 AND class_name = $2 AND subject_name = $3',
            [decoded.school_id, className, subjectName]
        );
        if (existing.rows.length > 0) return res.status(400).json({ error: 'Subject/Unit already exists for this class.' });
        const result = await pool.query(
            `INSERT INTO subjects (school_id, class_name, subject_name, teacher_id, unit_code, semester)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
            [decoded.school_id, className, subjectName, teacherId || null, unitCode || null, semester || null]
        );
        res.status(201).json(result.rows[0]);
    } catch (err) {
        console.error('Add subject error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.delete('/api/subjects/:id', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        await pool.query('DELETE FROM subjects WHERE id = $1 AND school_id = $2', [req.params.id, decoded.school_id]);
        res.json({ message: 'Subject deleted.' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.put('/api/subjects/:id/teacher', async (req, res) => {
    const token = req.header('x-auth-token');
    const { teacherId } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        await pool.query('UPDATE subjects SET teacher_id = $1 WHERE id = $2 AND school_id = $3', [teacherId || null, req.params.id, decoded.school_id]);
        res.json({ message: 'Teacher assigned.' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ── RESULTS (Admin) ──
app.get('/api/results', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const { student_id } = req.query;
        let query = 'SELECT r.*, s.full_name AS student_name, s.admission_number FROM results r JOIN students s ON r.student_id = s.id WHERE r.school_id = $1';
        const params = [decoded.school_id];
        if (student_id) { params.push(student_id); query += ` AND r.student_id = $${params.length}`; }
        query += ' ORDER BY r.academic_year DESC, r.created_at DESC';
        const result = await pool.query(query, params);
        res.json(result.rows);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

app.post('/api/results', async (req, res) => {
    const token = req.header('x-auth-token');
    const { studentId, subjectName, unitCode, score, grade, remarks, term, semester, academicYear } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const result = await pool.query(
            `INSERT INTO results (school_id, student_id, subject_name, unit_code, score, grade, remarks, term, semester, academic_year)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING *`,
            [decoded.school_id, studentId, subjectName, unitCode || null, score || null, grade || null, remarks || null, term || null, semester || null, academicYear]
        );
        res.status(201).json(result.rows[0]);
    } catch (err) {
        console.error('Add result error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.delete('/api/results/:id', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        await pool.query('DELETE FROM results WHERE id = $1 AND school_id = $2', [req.params.id, decoded.school_id]);
        res.json({ message: 'Result deleted.' });
    } catch (err) { m
        res.status(500).json({ error: err.message });
    }
});

// ── FEES ──

// Generate receipt number
function generateReceiptNumber() {
    const year = new Date().getFullYear();
    const random = Math.floor(Math.random() * 90000) + 10000;
    return `RCP-${year}-${random}`;
}

// Fee Structures
app.get('/api/fee-structures', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const { class_name, term, academic_year } = req.query;
        let query = 'SELECT * FROM fee_structures WHERE school_id = $1';
        const params = [decoded.school_id];
        if (class_name) { params.push(class_name); query += ` AND class_name = $${params.length}`; }
        if (term) { params.push(term); query += ` AND term = $${params.length}`; }
        if (academic_year) { params.push(academic_year); query += ` AND academic_year = $${params.length}`; }
        query += ' ORDER BY class_name, fee_name';
        const result = await pool.query(query, params);
        res.json(result.rows);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

app.post('/api/fee-structures', async (req, res) => {
    const token = req.header('x-auth-token');
    const { className, feeName, amount, term, academicYear } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const result = await pool.query(
            `INSERT INTO fee_structures (school_id, class_name, fee_name, amount, term, academic_year)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
            [decoded.school_id, className, feeName, amount, term || null, academicYear || null]
        );
        res.status(201).json(result.rows[0]);
    } catch (err) {
        console.error('Add fee structure error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.delete('/api/fee-structures/:id', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        await pool.query(
            'DELETE FROM fee_structures WHERE id = $1 AND school_id = $2',
            [req.params.id, decoded.school_id]
        );
        res.json({ message: 'Fee structure deleted.' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Fee Payments
app.get('/api/fee-payments', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const { student_id, term, academic_year } = req.query;
        let query = `
            SELECT fp.*, s.full_name AS student_name, s.admission_number,
                   s.grade_level, fs.fee_name
            FROM fee_payments fp
            JOIN students s ON fp.student_id = s.id
            LEFT JOIN fee_structures fs ON fp.fee_structure_id = fs.id
            WHERE fp.school_id = $1`;
        const params = [decoded.school_id];
        if (student_id) { params.push(student_id); query += ` AND fp.student_id = $${params.length}`; }
        if (term) { params.push(term); query += ` AND fp.term = $${params.length}`; }
        if (academic_year) { params.push(academic_year); query += ` AND fp.academic_year = $${params.length}`; }
        query += ' ORDER BY fp.created_at DESC';
        const result = await pool.query(query, params);
        res.json(result.rows);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

app.post('/api/fee-payments', async (req, res) => {
    const token = req.header('x-auth-token');
    const { studentId, feeStructureId, amountPaid, paymentMethod, term, academicYear, notes } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const receiptNumber = generateReceiptNumber();
        const result = await pool.query(
            `INSERT INTO fee_payments
                (school_id, student_id, fee_structure_id, amount_paid, payment_method, receipt_number, term, academic_year, notes)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *`,
            [decoded.school_id, studentId, feeStructureId || null, amountPaid, paymentMethod || 'cash', receiptNumber, term || null, academicYear || null, notes || null]
        );
        res.status(201).json(result.rows[0]);
    } catch (err) {
        console.error('Add payment error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.delete('/api/fee-payments/:id', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        await pool.query(
            'DELETE FROM fee_payments WHERE id = $1 AND school_id = $2',
            [req.params.id, decoded.school_id]
        );
        res.json({ message: 'Payment deleted.' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Student Fee Balance
app.get('/api/fee-balance/:studentId', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);

        // Get student info
        const studentRes = await pool.query(
            'SELECT * FROM students WHERE id = $1 AND school_id = $2',
            [req.params.studentId, decoded.school_id]
        );
        if (studentRes.rows.length === 0) return res.status(404).json({ error: 'Student not found.' });
        const student = studentRes.rows[0];

        // Get fee structures for student class
        const feesRes = await pool.query(
            'SELECT * FROM fee_structures WHERE school_id = $1 AND class_name = $2',
            [decoded.school_id, student.grade_level]
        );

        // Get total paid
        const paidRes = await pool.query(
            'SELECT COALESCE(SUM(amount_paid), 0) AS total_paid FROM fee_payments WHERE student_id = $1 AND school_id = $2',
            [req.params.studentId, decoded.school_id]
        );

        const totalFees = feesRes.rows.reduce((sum, f) => sum + parseFloat(f.amount), 0);
        const totalPaid = parseFloat(paidRes.rows[0].total_paid);
        const balance = totalFees - totalPaid;

        res.json({
            student,
            totalFees,
            totalPaid,
            balance,
            feeStructures: feesRes.rows
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Student portal — view own fees
app.get('/api/student/fees', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        if (decoded.role !== 'student') return res.status(403).json({ error: 'Access denied.' });

        const student = await pool.query('SELECT * FROM students WHERE id = $1', [decoded.id]);
        const gradeLevel = student.rows[0].grade_level;

        const feeStructures = await pool.query(
            'SELECT * FROM fee_structures WHERE school_id = $1 AND class_name = $2',
            [decoded.school_id, gradeLevel]
        );

        const payments = await pool.query(
            `SELECT fp.*, fs.fee_name FROM fee_payments fp
             LEFT JOIN fee_structures fs ON fp.fee_structure_id = fs.id
             WHERE fp.student_id = $1 ORDER BY fp.created_at DESC`,
            [decoded.id]
        );

        const totalFees = feeStructures.rows.reduce((sum, f) => sum + parseFloat(f.amount), 0);
        const totalPaid = payments.rows.reduce((sum, p) => sum + parseFloat(p.amount_paid), 0);

        res.json({
            feeStructures: feeStructures.rows,
            payments: payments.rows,
            totalFees,
            totalPaid,
            balance: totalFees - totalPaid
        });
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

// ── EXAMS & GRADING ──

// Helper — get grade from score
async function getGrade(schoolId, score) {
    const result = await pool.query(
        `SELECT grade, remarks FROM grading_systems
         WHERE school_id = $1 AND $2 BETWEEN min_score AND max_score
         LIMIT 1`,
        [schoolId, score]
    );
    return result.rows.length > 0 ? result.rows[0] : { grade: '—', remarks: '—' };
}

// Grading System
app.get('/api/grading-system', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const result = await pool.query(
            'SELECT * FROM grading_systems WHERE school_id = $1 ORDER BY min_score DESC',
            [decoded.school_id]
        );
        res.json(result.rows);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

app.post('/api/grading-system', async (req, res) => {
    const token = req.header('x-auth-token');
    const { minScore, maxScore, grade, remarks, points } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const result = await pool.query(
            `INSERT INTO grading_systems (school_id, min_score, max_score, grade, remarks, points)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
            [decoded.school_id, minScore, maxScore, grade, remarks || null, points || null]
        );
        res.status(201).json(result.rows[0]);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.delete('/api/grading-system/:id', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        await pool.query(
            'DELETE FROM grading_systems WHERE id = $1 AND school_id = $2',
            [req.params.id, decoded.school_id]
        );
        res.json({ message: 'Grade deleted.' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Exams
app.get('/api/exams', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const { class_name, term, academic_year } = req.query;
        let query = 'SELECT * FROM exams WHERE school_id = $1';
        const params = [decoded.school_id];
        if (class_name) { params.push(class_name); query += ` AND class_name = $${params.length}`; }
        if (term) { params.push(term); query += ` AND term = $${params.length}`; }
        if (academic_year) { params.push(academic_year); query += ` AND academic_year = $${params.length}`; }
        query += ' ORDER BY created_at DESC';
        const result = await pool.query(query, params);
        res.json(result.rows);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

app.post('/api/exams', async (req, res) => {
    const token = req.header('x-auth-token');
    const { examName, className, term, academicYear, examDate, totalMarks } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const result = await pool.query(
            `INSERT INTO exams (school_id, exam_name, class_name, term, academic_year, exam_date, total_marks)
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`,
            [decoded.school_id, examName, className, term || null, academicYear || null, examDate || null, totalMarks || 100]
        );
        res.status(201).json(result.rows[0]);
    } catch (err) {
        console.error('Add exam error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

app.delete('/api/exams/:id', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        await pool.query('DELETE FROM exam_marks WHERE exam_id = $1', [req.params.id]);
        await pool.query(
            'DELETE FROM exams WHERE id = $1 AND school_id = $2',
            [req.params.id, decoded.school_id]
        );
        res.json({ message: 'Exam deleted.' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Exam Marks
app.get('/api/exam-marks', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const { exam_id, student_id } = req.query;
        let query = `
            SELECT em.*, s.full_name AS student_name, s.admission_number, s.grade_level
            FROM exam_marks em
            JOIN students s ON em.student_id = s.id
            WHERE em.school_id = $1`;
        const params = [decoded.school_id];
        if (exam_id) { params.push(exam_id); query += ` AND em.exam_id = $${params.length}`; }
        if (student_id) { params.push(student_id); query += ` AND em.student_id = $${params.length}`; }
        query += ' ORDER BY s.full_name, em.subject_name';
        const result = await pool.query(query, params);
        res.json(result.rows);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});

app.post('/api/exam-marks', async (req, res) => {
    const token = req.header('x-auth-token');
    const { examId, studentId, subjectName, marksObtained } = req.body;
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);

        // Auto grade
        const gradeInfo = await getGrade(decoded.school_id, marksObtained);

        // Check if mark already exists — update if so
        const existing = await pool.query(
            'SELECT id FROM exam_marks WHERE exam_id = $1 AND student_id = $2 AND subject_name = $3',
            [examId, studentId, subjectName]
        );

        if (existing.rows.length > 0) {
            const result = await pool.query(
                `UPDATE exam_marks SET marks_obtained = $1, grade = $2, remarks = $3
                 WHERE id = $4 RETURNING *`,
                [marksObtained, gradeInfo.grade, gradeInfo.remarks, existing.rows[0].id]
            );
            return res.json(result.rows[0]);
        }

        const result = await pool.query(
            `INSERT INTO exam_marks (school_id, exam_id, student_id, subject_name, marks_obtained, grade, remarks)
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`,
            [decoded.school_id, examId, studentId, subjectName, marksObtained, gradeInfo.grade, gradeInfo.remarks]
        );
        res.status(201).json(result.rows[0]);
    } catch (err) {
        console.error('Add marks error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

// Class Results — with ranking
app.get('/api/exam-results/:examId', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);

        const examRes = await pool.query('SELECT * FROM exams WHERE id = $1 AND school_id = $2', [req.params.examId, decoded.school_id]);
        if (examRes.rows.length === 0) return res.status(404).json({ error: 'Exam not found.' });
        const exam = examRes.rows[0];

        const marksRes = await pool.query(
            `SELECT em.*, s.full_name AS student_name, s.admission_number
             FROM exam_marks em
             JOIN students s ON em.student_id = s.id
             WHERE em.exam_id = $1 AND em.school_id = $2
             ORDER BY s.full_name`,
            [req.params.examId, decoded.school_id]
        );

        // Group by student and calculate totals
        const studentMap = {};
        marksRes.rows.forEach(m => {
            if (!studentMap[m.student_id]) {
                studentMap[m.student_id] = {
                    student_id: m.student_id,
                    student_name: m.student_name,
                    admission_number: m.admission_number,
                    subjects: [],
                    total: 0,
                    count: 0
                };
            }
            studentMap[m.student_id].subjects.push(m);
            studentMap[m.student_id].total += parseFloat(m.marks_obtained || 0);
            studentMap[m.student_id].count++;
        });

        // Calculate averages and rank
        const students = Object.values(studentMap).map(s => ({
            ...s,
            average: s.count > 0 ? (s.total / s.count).toFixed(1) : 0
        }));

        students.sort((a, b) => b.average - a.average);
        students.forEach((s, i) => { s.rank = i + 1; });

        // Subject analysis
        const subjectMap = {};
        marksRes.rows.forEach(m => {
            if (!subjectMap[m.subject_name]) {
                subjectMap[m.subject_name] = { subject: m.subject_name, scores: [] };
            }
            subjectMap[m.subject_name].scores.push(parseFloat(m.marks_obtained || 0));
        });

        const subjectAnalysis = Object.values(subjectMap).map(s => ({
            subject: s.subject,
            avg: (s.scores.reduce((a,b) => a+b, 0) / s.scores.length).toFixed(1),
            highest: Math.max(...s.scores),
            lowest: Math.min(...s.scores),
            count: s.scores.length
        }));

        res.json({ exam, students, subjectAnalysis });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Student exam results for portal
app.get('/api/student/exam-results', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        if (decoded.role !== 'student') return res.status(403).json({ error: 'Access denied.' });
        const result = await pool.query(
            `SELECT em.*, e.exam_name, e.term, e.academic_year, e.total_marks, e.exam_date
             FROM exam_marks em
             JOIN exams e ON em.exam_id = e.id
             WHERE em.student_id = $1
             ORDER BY e.academic_year DESC, e.term, e.exam_name`,
            [decoded.id]
        );
        res.json(result.rows);
    } catch (err) {
        res.status(401).json({ error: 'Not authorized.' });
    }
});
// ── REPORTS ──

// Full student report card
app.get('/api/reports/student/:studentId', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);

        // Student info
        const studentRes = await pool.query(
            `SELECT s.*, p.full_name AS parent_name, p.phone AS parent_phone, p.relationship
             FROM students s
             LEFT JOIN parents p ON p.student_id = s.id
             WHERE s.id = $1 AND s.school_id = $2`,
            [req.params.studentId, decoded.school_id]
        );
        if (studentRes.rows.length === 0) return res.status(404).json({ error: 'Student not found.' });
        const student = studentRes.rows[0];

        // Exam marks
        const marksRes = await pool.query(
            `SELECT em.*, e.exam_name, e.term, e.academic_year, e.total_marks
             FROM exam_marks em
             JOIN exams e ON em.exam_id = e.id
             WHERE em.student_id = $1 AND em.school_id = $2
             ORDER BY e.academic_year DESC, e.term, e.exam_name`,
            [req.params.studentId, decoded.school_id]
        );

        // Fee balance
        const feeRes = await pool.query(
            `SELECT COALESCE(SUM(fs.amount), 0) AS total_fees
             FROM fee_structures fs WHERE fs.school_id = $1 AND fs.class_name = $2`,
            [decoded.school_id, student.grade_level]
        );
        const paidRes = await pool.query(
            `SELECT COALESCE(SUM(amount_paid), 0) AS total_paid
             FROM fee_payments WHERE student_id = $1 AND school_id = $2`,
            [req.params.studentId, decoded.school_id]
        );

        // School info
        const schoolRes = await pool.query('SELECT * FROM schools WHERE id = $1', [decoded.school_id]);

        res.json({
            student,
            marks: marksRes.rows,
            totalFees: parseFloat(feeRes.rows[0].total_fees),
            totalPaid: parseFloat(paidRes.rows[0].total_paid),
            school: schoolRes.rows[0]
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Class student list
app.get('/api/reports/class-list', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const { class_name } = req.query;
        let query = `SELECT s.*, p.full_name AS parent_name, p.phone AS parent_phone
                     FROM students s
                     LEFT JOIN parents p ON p.student_id = s.id
                     WHERE s.school_id = $1 AND s.status = 'active'`;
        const params = [decoded.school_id];
        if (class_name) { params.push(class_name); query += ` AND s.grade_level = $${params.length}`; }
        query += ' ORDER BY s.grade_level, s.full_name';
        const result = await pool.query(query, params);
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Exam summary report
app.get('/api/reports/exam-summary/:examId', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);

        const examRes = await pool.query(
            'SELECT * FROM exams WHERE id = $1 AND school_id = $2',
            [req.params.examId, decoded.school_id]
        );
        if (examRes.rows.length === 0) return res.status(404).json({ error: 'Exam not found.' });
        const exam = examRes.rows[0];

        const marksRes = await pool.query(
            `SELECT em.*, s.full_name AS student_name, s.admission_number
             FROM exam_marks em
             JOIN students s ON em.student_id = s.id
             WHERE em.exam_id = $1 AND em.school_id = $2
             ORDER BY s.full_name`,
            [req.params.examId, decoded.school_id]
        );

        const schoolRes = await pool.query('SELECT * FROM schools WHERE id = $1', [decoded.school_id]);

        // Group by student
        const studentMap = {};
        marksRes.rows.forEach(m => {
            if (!studentMap[m.student_id]) {
                studentMap[m.student_id] = {
                    student_id: m.student_id,
                    student_name: m.student_name,
                    admission_number: m.admission_number,
                    subjects: [],
                    total: 0,
                    count: 0
                };
            }
            studentMap[m.student_id].subjects.push(m);
            studentMap[m.student_id].total += parseFloat(m.marks_obtained || 0);
            studentMap[m.student_id].count++;
        });

        const students = Object.values(studentMap).map(s => ({
            ...s,
            average: s.count > 0 ? (s.total / s.count).toFixed(1) : 0
        }));
        students.sort((a, b) => b.average - a.average);
        students.forEach((s, i) => { s.rank = i + 1; });

        res.json({ exam, students, school: schoolRes.rows[0] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Fee report
app.get('/api/reports/fees', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const { class_name } = req.query;

        let query = `
            SELECT s.full_name, s.admission_number, s.grade_level,
                   COALESCE(SUM(fp.amount_paid), 0) AS total_paid
            FROM students s
            LEFT JOIN fee_payments fp ON fp.student_id = s.id AND fp.school_id = s.school_id
            WHERE s.school_id = $1 AND s.status = 'active'`;
        const params = [decoded.school_id];
        if (class_name) { params.push(class_name); query += ` AND s.grade_level = $${params.length}`; }
        query += ' GROUP BY s.id, s.full_name, s.admission_number, s.grade_level ORDER BY s.grade_level, s.full_name';

        const result = await pool.query(query, params);

        // Get total fees per class
        const feeStructures = await pool.query(
            'SELECT class_name, SUM(amount) AS total FROM fee_structures WHERE school_id = $1 GROUP BY class_name',
            [decoded.school_id]
        );
        const feeMap = {};
        feeStructures.rows.forEach(f => { feeMap[f.class_name] = parseFloat(f.total); });

        const students = result.rows.map(s => ({
            ...s,
            total_fees: feeMap[s.grade_level] || 0,
            balance: (feeMap[s.grade_level] || 0) - parseFloat(s.total_paid)
        }));

        res.json(students);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ── DASHBOARD ──
app.get('/api/dashboard', async (req, res) => {
    const token = req.header('x-auth-token');
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const schoolId = decoded.school_id;

        // Counts
        const [students, teachers, parents, activeStudents] = await Promise.all([
            pool.query('SELECT COUNT(*) FROM students WHERE school_id = $1', [schoolId]),
            pool.query('SELECT COUNT(*) FROM teachers WHERE school_id = $1', [schoolId]),
            pool.query('SELECT COUNT(*) FROM parents WHERE school_id = $1', [schoolId]),
            pool.query("SELECT COUNT(*) FROM students WHERE school_id = $1 AND status = 'active'", [schoolId])
        ]);

        // Fee stats
        const [totalFees, totalPaid] = await Promise.all([
            pool.query('SELECT COALESCE(SUM(amount), 0) AS total FROM fee_structures WHERE school_id = $1', [schoolId]),
            pool.query('SELECT COALESCE(SUM(amount_paid), 0) AS total FROM fee_payments WHERE school_id = $1', [schoolId])
        ]);

        // Students per class
        const classPopulation = await pool.query(
            `SELECT grade_level, COUNT(*) AS count
             FROM students WHERE school_id = $1 AND status = 'active'
             GROUP BY grade_level ORDER BY grade_level`,
            [schoolId]
        );

        // Fee collection per class
        const feePerClass = await pool.query(
            `SELECT s.grade_level,
                    COALESCE(SUM(fp.amount_paid), 0) AS collected,
                    COALESCE(SUM(fs.amount), 0) AS expected
             FROM students s
             LEFT JOIN fee_payments fp ON fp.student_id = s.id
             LEFT JOIN fee_structures fs ON fs.class_name = s.grade_level AND fs.school_id = s.school_id
             WHERE s.school_id = $1 AND s.status = 'active'
             GROUP BY s.grade_level ORDER BY s.grade_level`,
            [schoolId]
        );

        // Recent exam results
        const recentExams = await pool.query(
            `SELECT e.exam_name, e.class_name, e.term, e.academic_year,
                    COUNT(em.id) AS entries,
                    ROUND(AVG(em.marks_obtained), 1) AS avg_score
             FROM exams e
             LEFT JOIN exam_marks em ON em.exam_id = e.id
             WHERE e.school_id = $1
             GROUP BY e.id, e.exam_name, e.class_name, e.term, e.academic_year
             ORDER BY e.created_at DESC LIMIT 5`,
            [schoolId]
        );

        // Recent payments
        const recentPayments = await pool.query(
            `SELECT fp.*, s.full_name AS student_name, s.admission_number
             FROM fee_payments fp
             JOIN students s ON fp.student_id = s.id
             WHERE fp.school_id = $1
             ORDER BY fp.created_at DESC LIMIT 5`,
            [schoolId]
        );

        // Gender breakdown
        const genderBreakdown = await pool.query(
            `SELECT gender, COUNT(*) AS count
             FROM students WHERE school_id = $1 AND status = 'active'
             GROUP BY gender`,
            [schoolId]
        );

        res.json({
            counts: {
                students: parseInt(students.rows[0].count),
                teachers: parseInt(teachers.rows[0].count),
                parents: parseInt(parents.rows[0].count),
                activeStudents: parseInt(activeStudents.rows[0].count)
            },
            fees: {
                totalExpected: parseFloat(totalFees.rows[0].total),
                totalCollected: parseFloat(totalPaid.rows[0].total),
                balance: parseFloat(totalFees.rows[0].total) - parseFloat(totalPaid.rows[0].total)
            },
            classPopulation: classPopulation.rows,
            feePerClass: feePerClass.rows,
            recentExams: recentExams.rows,
            recentPayments: recentPayments.rows,
            genderBreakdown: genderBreakdown.rows
        });
    } catch (err) {
        console.error('Dashboard error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

// ── GLOBAL ERROR HANDLER ──
app.use((err, req, res, next) => {
    console.error('Unhandled error:', err.message);
    res.status(500).json({ error: 'Internal server error.' });
});

// ── HANDLE UNDEFINED ROUTES ──
app.use((req, res) => {
    res.status(404).json({ error: `Route ${req.method} ${req.url} not found.` });
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`🚀 Server running on http://localhost:${PORT}`));