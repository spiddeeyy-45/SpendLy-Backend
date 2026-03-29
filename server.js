import express from "express";
import { createClient } from "@supabase/supabase-js";
import dotenv from "dotenv";

dotenv.config();

const app = express();
app.use(express.json());

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

// Validation function
function validateRegister({ email, password, name, phone, location }) {

  const nameRegex = /^[A-Za-z ]+$/;
  const phoneRegex = /^[0-9]{10}$/;
  const locationRegex = /^[A-Za-z ]{2,30}$/;

  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

  const passwordRegex =
    /^(?=.*[A-Z])(?=.*[0-9])(?=.*[!@#$%^&*]).{8,}$/;

  if (!nameRegex.test(name)) {
    return "Name should contain only letters";
  }

  if (!locationRegex.test(location)) {
    return "Location must be a valid city name";
  }

  if (!emailRegex.test(email)) {
    return "Enter a valid email address";
  }

  if (!phoneRegex.test(phone)) {
    return "Phone must be 10 digits";
  }

  if (!passwordRegex.test(password)) {
    return "Password must be strong (8+ chars, capital, number, special char)";
  }

  return null;
}

//REGISTER
app.post("/register", async (req, res) => {
  try {
    const { email, password, name, phone, location, fcmToken } = req.body;

    // Empty check
    if (!email || !password || !name || !phone || !location) {
      return res.status(400).json({ error: "All fields are required" });
    }

    // Validation
    const validationError = validateRegister({
      email,
      password,
      name,
      phone,
      location
    });

    if (validationError) {
      return res.status(400).json({ error: validationError });
    }

    // Check EMAIL duplicate
    const { data: existingEmail } = await supabase
      .from("users")
      .select("email")
      .eq("email", email)
      .maybeSingle();

    if (existingEmail) {
      return res.status(400).json({ error: "Email already registered" });
    }

    //Check PHONE duplicate
    const { data: existingPhone } = await supabase
      .from("users")
      .select("phone")
      .eq("phone", phone)
      .maybeSingle();

    if (existingPhone) {
      return res.status(400).json({ error: "Phone number already exists" });
    }

    // Create auth user
    const { data, error } = await supabase.auth.signUp({
      email,
      password,
    });

    if (error) {
      if (error.message.includes("already registered")) {
        return res.status(400).json({ error: "Email already registered" });
      }
      return res.status(400).json({ error: error.message });
    }

    const user = data.user;

    if (!user) {
      return res.status(400).json({
        error: "User creation failed (check email confirmation settings)",
      });
    }

    //Insert into DB
    const { error: dbError } = await supabase
      .from("users")
      .insert([
        {
          id: user.id,
          name,
          phone,
          email,
          location,
          fcmToken:fcmToken||null,
        },
      ]);

    if (dbError) {
      return res.status(500).json({
        error: "Profile insert failed",
        details: dbError.message,
      });
    }

    // Success
    res.status(201).json({
      message: "User registered successfully",
    });

  } catch (err) {
    console.error("Register Crash:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});

// LOGIN
app.post("/login", async (req, res) => {
  try {
    const { email, password, fcmToken } = req.body;

    // Check empty
    if (!email || !password) {
      return res.status(400).json({ error: "Email & password required" });
    }
    

    // Sign in
    const { data, error } = await supabase.auth.signInWithPassword({
      email,
      password,
    });

    if (error) {
      return res.status(400).json({ error: error.message });
    }
    if (fcmToken) {
  await supabase
    .from("users")
    .update({ fcmToken: fcmToken })
    .eq("id", data.user.id);
}

    // Success
    res.json({
      message: "Login successful",
      token: data.session.access_token,
      user: data.user,
    });

  } catch (err) {
    console.error("Login Crash:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});

// START SERVER
app.listen(process.env.PORT || 3000, () => {
  console.log(`Server started on port ${process.env.PORT || 3000}`);
});