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
// ================== GET VEHICLES WITH MONTHLY STATS ==================
app.get("/vehicles", getUserFromToken, async (req, res) => {
  try {

    const { data, error } = await supabase
      .from("vehicles")
      .select(`
        *,
        vehicle_expenses (
          amount,
          created_at
        )
      `)
      .eq("user_id", req.user.id);

    if (error) throw error;

    // 🧠 Current month/year
    const now = new Date();
    const currentMonth = now.getMonth();
    const currentYear = now.getFullYear();

    // 🔥 Calculate monthly totals
    const vehiclesWithStats = data.map(vehicle => {

      const totalThisMonth = (vehicle.vehicle_expenses || [])
        .filter(exp => {
          const d = new Date(exp.created_at);
          return (
            d.getMonth() === currentMonth &&
            d.getFullYear() === currentYear
          );
        })
        .reduce((sum, exp) => sum + exp.amount, 0);

      return {
        ...vehicle,
        total_this_month: totalThisMonth
      };
    });

    res.json({
      success: true,
      vehicles: vehiclesWithStats
    });

  } catch (err) {
    console.error("Fetch Vehicles Crash:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});
// Add Vehicle Expense 
app.post("/add-vexpense", getUserFromToken, async (req, res) => {
  try {
    const user_id = req.user.id;
    let { vehicle_id, type, amount } = req.body;

    if (!vehicle_id || !type || !amount) {
      return res.status(400).json({ error: "Missing fields" });
    }

    const allowedTypes = [
      "fuel", "oil", "service", "brake",
      "gear", "accessories", "tyre",
      "insurance", "other"
    ];

    if (!allowedTypes.includes(type)) {
      return res.status(400).json({ error: "Invalid type" });
    }

    const { data, error } = await supabase
      .from("vehicle_expenses")
      .insert([{
        user_id,
        vehicle_id,
        type,
        amount
      }])
      .select();

    if (error) throw error;

    res.status(201).json({
      success: true,
      expense: data[0]
    });

  } catch (err) {
    console.error("Add Expense Error:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});
//vehicle stat
app.get("/vehicle-stats", getUserFromToken, async (req, res) => {
  try {
    const { vehicle_id } = req.query;

    if (!vehicle_id) {
      return res.status(400).json({ error: "vehicle_id required" });
    }

    const { data, error } = await supabase
      .from("vehicle_expenses")
      .select("type, amount, created_at")
      .eq("vehicle_id", vehicle_id)
      .eq("user_id", req.user.id);

    if (error) throw error;

    const now = new Date();

    // 🔥 TIMEZONE SAFE KEYS
    const currentMonthKey = now.toISOString().slice(0, 7);
    const todayKey = now.toISOString().slice(0, 10);

    const lastMonthDate = new Date(now);
    lastMonthDate.setMonth(now.getMonth() - 1);
    const lastMonthKey = lastMonthDate.toISOString().slice(0, 7);
    let lastMonthTotal = 0;  

    let total = 0;

    let fuel = 0, fuelToday = 0, fuelLastMonth = 0;
    let service = 0, serviceToday = 0, serviceLastMonth = 0;

    data.forEach(exp => {
      const d = new Date(exp.created_at);

      const expMonthKey = d.toISOString().slice(0, 7);
      const expDayKey = d.toISOString().slice(0, 10);

      // 🔥 CURRENT MONTH
      if (expMonthKey === currentMonthKey) {
        total += exp.amount;

        if (exp.type === "fuel") fuel += exp.amount;
        if (exp.type === "service") service += exp.amount;
      }

      // 🔥 TODAY
      if (expDayKey === todayKey) {
        if (exp.type === "fuel") fuelToday += exp.amount;
        if (exp.type === "service") serviceToday += exp.amount;
      }

      // 🔥 LAST MONTH
      if (expMonthKey === lastMonthKey) {
        lastMonthTotal+=exp.amount;
        if (exp.type === "fuel") fuelLastMonth += exp.amount;
        if (exp.type === "service") serviceLastMonth += exp.amount;
      }
    });

    // 🔥 AVG PER DAY (based on days passed)
    const todayDate = now.getDate();
    const avgPerDay = todayDate > 0 ? total / todayDate : 0;

    res.json({
      success: true,
      stats: {
        total,
        totalLastMonth:lastMonthTotal,
        
        fuel,
        fuelToday,
        fuelLastMonth,

        service,
        serviceToday,
        serviceLastMonth,

        avgPerDay
      }
    });

  } catch (err) {
    console.error("Stats Error:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});



// ================== SERVER ==================
app.listen(process.env.PORT || 3000, () => {
  console.log(`Server running on port ${process.env.PORT || 3000}`);
});