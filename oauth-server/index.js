const express = require("express")
const axios = require("axios")
const cors = require("cors")
const path = require("path")
const cookieParser = require("cookie-parser")
const {setSecureCookie} = require("./services/index")
require("dotenv").config({ path: path.join(__dirname, ".env") })


const app = express()


const PORT = process.env.PORT || 4000
app.use(cookieParser())
app.use(cors({
    origin: process.env.FRONTEND_URL || "http://localhost:3000",
    credentials: true,
}))

app.get("/", (req, res) => {
    res.send(`Server started on ${PORT}`)
})

app.get("/auth/github", (req, res) => {
    const githubAuthUrl = `https://github.com/login/oauth/authorize?client_id=${process.env.GITHUB_CLIENT_ID}&scope=user,repo,security_events`
    res.redirect(githubAuthUrl)
})

app.get("/auth/github/callback", async (req, res) => {
    const { code } = req.query;
    if (!code) {
        return res.status(400).json({ message: "Missing authorization code" })
    }

    try {
        const tokenResponse = await axios.post("https://github.com/login/oauth/access_token",
            {
                client_id: process.env.GITHUB_CLIENT_ID,
                client_secret: process.env.GITHUB_CLIENT_SECRET,
                code
            }, {
                headers: { Accept: "application/json" }
            }
        )
        const accessToken = tokenResponse.data.access_token;
        if (!accessToken) {
            return res.status(400).json({
                message: "Failed to obtain access token",
                error: tokenResponse.data.error_description || tokenResponse.data.error
            })
        }
        setSecureCookie(res, accessToken)
        return res.redirect(`${process.env.FRONTEND_URL}/v2/profile/github`)
    } catch (e) {
        return res.status(500).json({ message: "Error exchanging code for token" })
    }
})
app.get("/auth/google", (req, res) => {
    const params = new URLSearchParams({
        client_id: process.env.GOOGLE_CLIENT_ID,
        redirect_uri: `http://localhost:${PORT}/auth/google/callback`,
        response_type: "code",
        scope: "profile email",
    })
    const googleAuthUrl = `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`

    res.redirect(googleAuthUrl)
})

app.get("/auth/google/callback", async (req, res) => {
    const { code } = req.query;
    if (!code) {
        return res.status(400).send("Authorization code not provided")
    }

    try {
        const tokenResponse = await axios.post(
            "https://oauth2.googleapis.com/token",
            new URLSearchParams({
                client_id: process.env.GOOGLE_CLIENT_ID,
                client_secret: process.env.GOOGLE_CLIENT_SECRET,
                code,
                grant_type: "authorization_code",
                redirect_uri: `http://localhost:${PORT}/auth/google/callback`,
            }),
            {
                headers: { "Content-Type": "application/x-www-form-urlencoded" },
            }
        )
        const accessToken = tokenResponse.data.access_token
        if (!accessToken) {
            return res.status(400).json({
                message: "Failed to obtain access token",
                error: tokenResponse.data.error_description || tokenResponse.data.error,
            })
        }

        setSecureCookie(res, accessToken)
        return res.redirect(`${process.env.FRONTEND_URL}/v2/profile/google`)
    } catch (e) {
        console.error(e);
        return res.status(500).json({ message: "Error exchanging code for token" })
    }
})

function verifyAccessToken(req, res, next) {
    if (!req.cookies.access_token) {
        return res.status(403).json({ error: "Access denied" })
    }
    next()
}

app.get("/user/profile/github", verifyAccessToken, async (req, res) => {
    try {
        const { access_token } = req.cookies
        const response = await axios.get("https://api.github.com/user", {
            headers: {
                Authorization: `Bearer ${access_token}`,
            },
        })
        return res.json({ user: response.data })
    } catch (error) {
        console.error(error)
        return res.status(500).json({ error: "Failed to fetch GitHub user profile" })
    }
})

app.get("/user/profile/google", verifyAccessToken, async (req, res) => {
    try {
        const { access_token } = req.cookies
        const response = await axios.get("https://www.googleapis.com/oauth2/v2/userinfo", {
            headers: {
                Authorization: `Bearer ${access_token}`,
            },
        })
        return res.json({ user: response.data })
    } catch (error) {
        console.error(error)
        return res.status(500).json({ error: "Failed to fetch Google user profile" })
    }
})

app.listen(PORT, () => {
    console.log(`Server Started on port ${PORT}!`)
})
