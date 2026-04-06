import express from "express";
import pg from "pg";
import bcrypt from "bcrypt";
import session from "express-session";
import passport from "passport";
import { Strategy } from "passport-local";
import env from "dotenv";

const app = express();
const port = 3000;
const saltRounds = 10;
env.config();

const db = new pg.Pool({
  user: "postgres",
  host: "localhost",
  database: "Authentication",
  password: "MojeHesloNaPostgres",
  port: 5432,
});

app.use(express.urlencoded({ extended: true }));
app.use(express.static("public"));

app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: true,
  }),
);

app.use(passport.initialize());
app.use(passport.session());

app.get("/", (req, res) => {
  res.render("home.ejs");
});

app.get("/login", (req, res) => {
  res.render("login.ejs");
});

app.get("/register", (req, res) => {
  res.render("register.ejs");
});

app.get("/secrets", (req, res) => {
  if (req.isAuthenticated()) {
    res.render("secrets.ejs");
  } else {
    res.redirect("/login");
  }
});

app.post("/register", async (req, res) => {
  const { username: email, password } = req.body;

  if (!email || !password) {
    return res.render("register.ejs", { message: "Fill all the fields" });
  }
  if (password.length < 8) {
    return res.render("register.ejs", {
      message: "Password must be at least 8 characters long",
    });
  }

  try {
    const hash = await bcrypt.hash(password, saltRounds);
    const result = await db.query(
      "INSERT INTO users (username, password) VALUES ($1, $2) RETURNING *",
      [email, hash],
    );
    const user = result.rows[0];
    console.log(user);
    req.login(user, (err) => {
      console.log(err);
      res.redirect("/secrets");
    });
  } catch (err) {
    if (err.code === "23505") {
      return res.render("register.ejs", { message: "Email already in use." });
    }
    console.log(err);
    res.status(500).send("something went wrong");
  }
});

/* app.post("/register", async (req, res) => {
  const { username: email, password } = req.body;

  try {
    const checkResult = await db.query(
      "SELECT * FROM users WHERE username = $1",
      [email],
    );

    if (checkResult.rows.length > 0) {
      res.render("register.ejs", { message: "Email already in use." });
    } else {
      bcrypt.hash(password, saltRounds, async (err, hash) => {
        if (err) {
          console.log("Something went wrong while hashing: " + err);
        } else {
          const result = await db.query(
            "INSERT INTO users (email, password) VALUES ($1, $2)",
            [email, password],
          );
          console.log(result);
          res.render("secrets.ejs");
        }
      });
    }
  } catch (err) {
    console.log(err);
  }
}); */

app.post(
  "/login",
  passport.authenticate("local", {
    successRedirect: "/secrets",
    failureRedirect: "/login",
  }),
);

passport.use(
  new Strategy(async function verify(username, password, cb) {
    try {
      const result = await db.query("SELECT * FROM users WHERE username = $1", [
        username,
      ]);
      if (result.rows.length > 0) {
        const user = result.rows[0];
        const dbHashedPassword = user.password;

        bcrypt.compare(password, dbHashedPassword, (err, result) => {
          if (err) {
            return cb(err);
          } else {
            if (result) {
              return cb(null, user);
            } else {
              return cb(null, false);
            }
          }
        });
      } else {
        return cb("User not found");
      }
    } catch (err) {
      return cb(err);
    }
  }),
);

passport.serializeUser((user, cb) => {
  cb(null, user);
});

passport.deserializeUser((user, cb) => {
  cb(null, user);
});

app.listen(port, () => {
  console.log(`Server running on port ${port}`);
});
