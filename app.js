const express = require('express');
const bcrypt = require('bcrypt');
const app = express();

app.use(express.json());

const salt = 10;

let users = [
    {id: 1, username: 'admin', password: bcrypt.hashSync('secret123', salt), email: 'admin@test.com', role: 'admin'},
    {id: 2, username: 'user1', password: bcrypt.hashSync('qwerty', salt), email: 'user1@test.com', role: 'user'}
];

app.get('/users', (req, res) => {
    const safeUsers = users.map(user => ({
        username: user.username,
        email: user.email,
        role: user.role
    }));
    res.json(safeUsers);
});

app.put('/users/:id', checkAdmin, (req, res) => {
    const userId = parseInt(req.params.id);
    const user = users.find(u => u.id === userId);
    const allowedUpdates = ['email', 'password'];
    const updates = Object.keys(req.body);

    const isValid = updates.every(field => allowedUpdates.includes(field));
    if (!isValid) return res.status(400).send('Invalid updates')


    if (!user) return res.status(404).send('User not found');

    Object.assign(user, req.body);
    res.json(user);
});

app.post('/register', async (req, res) => {
    const { username, password, email, role } = req.body;
    const hashedPassword = await bcrypt.hash(password, salt);

    const newUser = {
        id: users.length + 1,
        username: username,
        password: hashedPassword,
        email: email,
        role: role || 'user'
    };

    users.push(newUser);
    res.json({ message: 'User registered successfully' });
});

app.post('/login', async (req, res) => {
    const { username, password } = req.body;
    const user = users.find(u => u.username === username);

    if (!user) {
        return res.status(401).json({ error: 'User not found' });
    }

    const passwordMatch = await bcrypt.compare(password, user.password);

    if (passwordMatch) {
        res.json({ message: 'Login successful', user: { username: user.username, role: user.role } });
    } else {
        res.status(401).json({ error: 'Incorrect password' });
    }
});

function checkAdmin(req, res, next){
    if (req.query.token !== 'admin_token'){
        return res.status(403).send('Forbidden');
    }
    next();
}

app.listen(3000, () => console.log('Server running on http://localhost:3000'));




