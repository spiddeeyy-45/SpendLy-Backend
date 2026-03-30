import express from "express";
import { createClient } from "@supabase/supabase-js";
import dotenv from "dotenv";
import rateLimit from "express-rate-limit";
import helmet from "helmet";
import validator from "validator";

dotenv.config();

const app = express();

// Security middlewares
app.use(helmet());
app.use(express.json());

// Rate limiting (important for SaaS)
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
});
app.use(limiter);

// 🔌 Supabase
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);



// ================== COMMON AUTH MIDDLEWARE ==================
const getUserFromToken = async (req, res, next) => {
  try {
    const token = req.headers.authorization?.split(" ")[1];

    if (!token) {
      return res.status(401).json({ error: "No token provided" });
    }

    const {
      data: { user },
      error
    } = await supabase.auth.getUser(token);

    if (error || !user) {
      return res.status(401).json({ error: "Unauthorized" });
    }

    req.user = user;
    next();

  } catch (err) {
    return res.status(500).json({ error: "Auth middleware failed" });
  }
};



// ================== VALIDATION ==================
function validateRegister({ email, password, name, phone, location }) {

  if (!validator.isEmail(email)) return "Invalid email";

  if (!validator.isStrongPassword(password, {
    minLength: 8,
    minUppercase: 1,
    minNumbers: 1,
    minSymbols: 1,
  })) return "Weak password";

  if (!/^[A-Za-z ]+$/.test(name)) return "Invalid name";

  if (!/^[0-9]{10}$/.test(phone)) return "Invalid phone";

  if (!/^[A-Za-z ]{2,30}$/.test(location)) return "Invalid location";

  return null;
}

function validateVehicle({ company, model, number_plate, year, type }) {

  if (!/^[A-Za-z ]{2,30}$/.test(company)) return "Invalid company";
  if (!/^[A-Za-z0-9 ]{1,30}$/.test(model)) return "Invalid model";
  if (!/^[A-Z0-9 ]{6,15}$/.test(number_plate)) return "Invalid plate";

  if (year && (year < 1980 || year > new Date().getFullYear()))
    return "Invalid year";

  if (!["bike", "car"].includes(type))
    return "Invalid type";

  return null;
}



// ================== REGISTER ==================
app.post("/register", async (req, res) => {
  try {
    let { email, password, name, phone, location, fcmToken } = req.body;

    if (!email || !password || !name || !phone || !location) {
      return res.status(400).json({ error: "All fields required" });
    }

    // sanitize
    email = validator.normalizeEmail(email);
    name = validator.escape(name);
    location = validator.escape(location);

    const validationError = validateRegister({
      email, password, name, phone, location
    });

    if (validationError) {
      return res.status(400).json({ error: validationError });
    }

    // Create auth user
    const { data, error } = await supabase.auth.signUp({
      email,
      password,
    });

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    const user = data.user;

    if (!user) {
      return res.status(400).json({
        error: "User creation failed"
      });
    }

    // Insert profile
    const { error: dbError } = await supabase
      .from("users")
      .insert([{
        id: user.id,
        name,
        phone,
        email,
        location,
        fcmToken: fcmToken || null
      }]);

    // rollback if failed
    if (dbError) {
      await supabase.auth.admin.deleteUser(user.id);

      return res.status(500).json({
        error: "Profile insert failed"
      });
    }

    res.status(201).json({
      message: "User registered successfully"
    });

  } catch (err) {
    console.error("Register Crash:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});



// ================== LOGIN ==================
app.post("/login", async (req, res) => {
  try {
    let { email, password, fcmToken } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: "Email & password required" });
    }

    email = validator.normalizeEmail(email);

    const { data, error } = await supabase.auth.signInWithPassword({
      email,
      password,
    });

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    if (!data.session) {
      return res.status(400).json({
        error: "Please verify your email"
      });
    }

    // Update FCM safely
    if (fcmToken && fcmToken.length > 20) {
      await supabase
        .from("users")
        .update({ fcmToken })
        .eq("id", data.user.id);
    }

    res.json({
      message: "Login successful",
      token: data.session.access_token,
      user: {
        id: data.user.id,
        email: data.user.email
      }
    });

  } catch (err) {
    console.error("Login Crash:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});



// ================== ADD VEHICLE ==================
app.post("/add-vehicle", getUserFromToken, async (req, res) => {
  try {
    const user_id = req.user.id;

    let { type, company, model, number_plate, year } = req.body;

    if (!company || !model || !number_plate || !type) {
      return res.status(400).json({ error: "All fields required" });
    }

    // sanitize
    company = validator.escape(company);
    model = validator.escape(model);
    number_plate = number_plate.replace(/\s/g, "").toUpperCase();

    const validationError = validateVehicle({
      company, model, number_plate, year, type
    });

    if (validationError) {
      return res.status(400).json({ error: validationError });
    }

    const { data: existing } = await supabase
      .from("vehicles")
      .select("id")
      .eq("user_id", user_id)
      .eq("number_plate", number_plate)
      .maybeSingle();

    if (existing) {
      return res.status(400).json({ error: "Vehicle already exists" });
    }

    const { data, error } = await supabase
      .from("vehicles")
      .insert([{
        user_id,
        type,
        company,
        model,
        number_plate,
        year
      }])
      .select();

    if (error) throw error;

    res.status(201).json({
      success: true,
      vehicle: data[0]
    });

  } catch (err) {
    console.error("Add Vehicle Crash:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});



// ================== GET VEHICLES ==================
app.get("/vehicles", getUserFromToken, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("vehicles")
      .select("*")
      .eq("user_id", req.user.id)
      .order("created_at", { ascending: false });

    if (error) throw error;

    res.json({
      success: true,
      vehicles: data
    });

  } catch (err) {
    console.error("Fetch Vehicles Crash:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});



// ================== SERVER ==================
app.listen(process.env.PORT || 3000, () => {
  console.log(`Server running on port ${process.env.PORT || 3000}`);
});