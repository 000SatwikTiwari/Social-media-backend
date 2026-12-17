
require("dotenv").config();

const mongoose = require("mongoose");
const express = require("express");
const nodemailer = require("nodemailer");
const crypto = require("crypto");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const app = express();
const cookieParser = require("cookie-parser");
const { type } = require("os");
const { kMaxLength } = require("buffer");

app.use(express.json());
app.use(cookieParser());
app.use(express.static(__dirname));

//protected route middleware

function authMiddleware(req, res, next) {
  try {

    if (!req.headers.authorization) {
      return res.status(401).json({
        message: "Please login first"
      });
    }

    const current_token = req.headers.authorization.split(" ")[1];

    if (!current_token) {
      return res.status(401).json({
        message: "Token missing"
      });
    }

    const Real_token = process.env.JWT_SECRET;

    const decoded = jwt.verify(current_token, Real_token);

    const email = decoded.email;

    req.email = email;// req me ye info daldi taki kisi protected rout pe isko track kr ske ki hai kaun

    next();

  }
  catch (error) {
    return res.status(401).json({
      message: "Invalid or expired token"
    });
  }
}





// Gmail transporter
const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});

const userSchema = mongoose.Schema({
  email: {
    type: String,
    required: true,
    unique: true,
    trim: true,
    match: /^[^\s@]+@[^\s@]+\.[^\s@]+$/
  },
  name: {
    type: String,
    required: true,
    maxlength: 50
  },
  about: {
    type: String,
    default: "nothing",
    MaxLength: 500
  },
  role: {
    type: String,
    required: true,
  },
  password: {
    type: String,
    required: true,
    minlength: 6,
    MaxLength: 10
  }

})

const user = mongoose.model("user", userSchema);

async function serveron() {
  try {
    await mongoose.connect(process.env.MONGODB_URI);

    console.log("MongoDB connected");

    const PORT = process.env.PORT || 3000;

    app.listen(PORT, () => {
      console.log(`Server running on port ${PORT}`);
    });
  }
  catch (e) {
    console.log(e);
  }
}

//register
function generateOTP() {
  return crypto.randomInt(100000, 1000000).toString();
}

app.post("/register", async (req, res) => {
  try {
    const email = req.body.email;
    const name = req.body.name;
    const about = req.body.about;
    const password = req.body.password;

    if (await user.findOne({ email: email })) {
      return res.status(400).json({
        message: "Alredy exists , please login !!"
      })
    }
    if (!email) {
      return res.status(400).json({
        message: "Email is necessary"
      })
    }
    if (!name) {
      return res.status(400).json({
        message: "Name is necessary"
      })
    }

    if (email === "000satwiktiwari@gmail.com") {
      req.body.role = "admin"
    }
    else {
      req.body.role = "user"
    }

    const otp = await generateOTP();

    const d = {
      email: email,
      name: name,
      password: password,
      role: req.body.role,
      otp: otp,
      expiry: Date.now() + 2 * 60 * 1000
    }

    // Send OTP using Gmail
    await transporter.sendMail({
      from: process.env.EMAIL_USER,
      to: email,
      subject: "Your Registration OTP",
      html: `
            <h2>Email Verification</h2>
            <p>Your OTP is:</p>
            <h1>${otp}</h1>
            <p>This OTP is valid for 2 minutes.</p>
        `
    });

    res.status(200).cookie("d", JSON.stringify(d), {
      httpOnly: true,
      secure: true,
      maxAge: 2 * 60 * 1000,
      path: "/verify-otp"
    }).json({
      message: "veify otp"
    })

  }
  catch (error) {
    console.log(error);

    res.status(500).json({
      message: "Registration failed"
    });
  }

})

app.post("/verify-otp", async (req, res) => {
  try {

    const data = JSON.parse(req.cookies.d || "{}");

    const email = data.email;
    const name = data.name;
    const about = data.about;
    const password = data.password;
    const otp = data.otp;
    const expiry = data.expiry;
    const role = data.role;

    if (!otp || Date.now() > expiry) {
      return res.status(400).json({
        message: "Expired"
      });
    }

    const entered_otp = req.body.otp;

    if (entered_otp != otp) {
      return res.status(400).json({
        message: "Wrong OTP try again"
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const d = {
      email: email,
      name: name,
      about: about,
      password: hashedPassword,
      role: role
    };

    await user.create(d);

    return res.status(200)
      .clearCookie("d", { path: "/verify-otp" })
      .json({
        message: "Account created, Please login now"
      });

  }
  catch (error) {
    console.log(error);

    return res.status(500).json({
      message: "Verification failed"
    });
  }
});


//login

app.post("/login", async (req, res) => {

  try {
    const email = req.body.email;
    const password = req.body.password;

    const saved_pass = await user.findOne({ email: email }).select("password");

    const isMatch = await bcrypt.compare(
      password,
      saved_pass.password
    );

    if (!isMatch) {
      return res.status(401).json({
        message: "Wrong password !!"
      });
    }
/////////////////////////////////////
    const accessToken = jwt.sign(
      {
        email: email
      },
      process.env.JWT_SECRET,  //kept in JWT_SECRET in .env file , which no one can get
      {
        expiresIn: "15m"
      }
    );
    // 6. Generate REFRESH TOKEN (7 days)
    const refreshToken = jwt.sign(
      {
        email: email

      },
      process.env.JWT_REFRESH_SECRET,
      {
        expiresIn: "7d"
      }
    );

    res.cookie("refreshToken", refreshToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
      maxAge: 7 * 24 * 60 * 60 * 1000
    });

    // 8. Send access token to frontend
    res.status(200).json({
      message: "Login successful",
      accessToken: accessToken
    });

  }
  catch (error) {

    console.log(error);

    res.status(500).json({
      message: "Login failed"
    });

  }

})
app.post("/refresh-token", async (req, res) => {
  try {
    const refreshToken = req.cookies.refreshToken;

    if (!refreshToken) {
      return res.status(401).json({
        message: "Refresh token missing !! Login again"
      });
    }

    const decoded = jwt.verify(
      refreshToken,        //with the help of this we got current user , who is using this
      process.env.JWT_REFRESH_SECRET
    );

    //ye nikala payload info 
    const email = decoded.email;


    //generate new access tokns

    const newAccessToken = jwt.sign(
      { email: email },
      process.env.JWT_SECRET,    //updated 
      { expiresIn: "15m" }
    )
    res.status(200).json({
      message: "New access token generated",
      accessToken: newAccessToken
    });

  }
  catch (error) {
    return res.status(401).json({
      message: "Invalid or expired token"
    });
  }
})
//my profile -edit profile - delete it

//make model for post having column user and post and object id hogi hi har post ki 
//usi id se post ki id nikal ke usi id ko use krke coments ki table bhi bnani hai 

//only have the profile data:
app.get("/my-profile", authMiddleware, async (req, res) => {

  try {
    const email = req.email;
    const data = await user.findOne({ email: email });
    if (!data) {
      return res.status(404).json({
        message: "User not found"
      });
    }

    const name = data.name;
    const about = data.about;
    const role = data.role;

    const summary = {
      email: email,
      name: name,
      about: about,
      role: role
    }

    res.status(200).json(summary)
  }
  catch (error) {
    return res.status(401).json({
      message: error
    });
  }

})

//////
const postSchema = new mongoose.Schema({
  email: {
    type: String,
    required: true,
    trim: true,
    match: /^[^\s@]+@[^\s@]+\.[^\s@]+$/
  },
  post: {
    type: String,
    required: true,
    maxlength: 1000
  },
  createdAt: {
    type: Date,
    default: Date.now()
  },
  like_count: {
    type: Number,
    default: 0
  }
})

const post = mongoose.model("post", postSchema);


app.post("/post", authMiddleware, async (req, res) => {
  try {
    const email = req.email;

    const postText = req.body.post;

    if (!postText || postText.trim() === "") {
      return res.status(400).json({
        message: "Empty post cannot be generated"
      });
    }

    const data = {
      email: email,
      post: postText,
      createdAt: Date.now()
    };

    const response = await post.create(data);

    res.status(201).json({
      message: "Posted",
      data: response
    });

  }
  catch (e) {
    console.log(e);
    res.status(500).json({
      message: "Internal Server Error"
    });
  }
});



///comments 

const commentSchema = new mongoose.Schema({
  comment: {
    type: String,
    required: true,
    maxlength: 1000,
    trim: true
  },

  post_id: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "post",
    required: true
  },

  commentor_email: {
    type: String,
    required: true,
    trim: true,
    match: /^[^\s@]+@[^\s@]+\.[^\s@]+$/
  },

  createdAt: {
    type: Date,
    default: Date.now
  }
});

const Comment = mongoose.model("comment", commentSchema);


app.post("/comment", authMiddleware, async (req, res) => {

  try {
    const commentor_email = req.email;

    const commentText = req.body.comment;
    const post_id = req.body.post_id;

    if (!commentText || commentText.trim() === "") {
      return res.status(400).json({
        message: "Empty comment cannot be generated"
      });
    }

    const data = {
      comment: commentText,
      commentor_email: commentor_email,
      post_id: post_id
    };

    const result = await Comment.create(data);

    return res.status(201).json({
      message: "Commented",
      data: result
    });

  }
  catch (e) {
    return res.status(500).json({
      message: "Internal Server Error"
    });
  }

});


///replies 

const replySchema = new mongoose.Schema({

  reply: {
    type: String,
    required: true,
    maxlength: 1000,
    trim: true
  },

  comment_id: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "comment",
    required: true
  },

  replier_email: {
    type: String,
    required: true,
    trim: true,
    match: /^[^\s@]+@[^\s@]+\.[^\s@]+$/
  },

  createdAt: {
    type: Date,
    default: Date.now
  }

});

const Reply = mongoose.model("reply", replySchema);


app.post("/reply", authMiddleware, async (req, res) => {

  try {
    const replier_email = req.email;

    const replyText = req.body.reply;
    const comment_id = req.body.comment_id;

    if (!replyText || replyText.trim() === "") {
      return res.status(400).json({
        message: "Empty reply cannot be generated"
      });
    }

    const data = {
      reply: replyText,
      replier_email: replier_email,
      comment_id: comment_id
    };

    const result = await Reply.create(data);

    return res.status(201).json({
      message: "Replied!",
      data: result
    });

  }
  catch (e) {
    return res.status(500).json({
      message: "Internal Server Error"
    });
  }

});


//like
//table to see who liked 

const likerSchema = new mongoose.Schema({

  liker_email: {
    type: String,
    required: true,
    trim: true,
    match: /^[^\s@]+@[^\s@]+\.[^\s@]+$/
  },

  post_id: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "post",
    required: true
  }

});

// One user can like a particular post only once
likerSchema.index(
  { liker_email: 1, post_id: 1 },
  { unique: true }
);

const Like = mongoose.model("like", likerSchema);

app.put("/like/:post_id", authMiddleware, async (req, res) => {

  try {

    const post_id = req.params.post_id;
    const liker_email = req.email.trim();

    // Check whether post exists
    const postExists = await Post.findById(post_id);

    if (!postExists) {
      return res.status(404).json({
        message: "Post not found"
      });
    }

    // Save like
    const data = {
      post_id: post_id,
      liker_email: liker_email
    };

    await Like.create(data);

    // Increase like count
    await Post.updateOne(
      { _id: post_id },
      { $inc: { like_count: 1 } }
    );

    return res.status(201).json({
      message: "Post Liked!"
    });

  }
  catch (e) {

    if (e.code === 11000) {
      return res.status(409).json({
        message: "You have already liked this post"
      });
    }

    return res.status(500).json({
      message: "Internal Server Error"
    });
  }

});

//update:

//edit my profile
app.put("/edit-profile", authMiddleware, async (req, res) => {
  try {
    const email = req.email;

    const newabout = req.body.about;
    const newname = req.body.name;

    let result;

    if (newabout && !newname) {
      result = await user.updateOne(
        { email: email },
        {
          $set: {
            about: newabout
          }
        }
      );
    }
    else if (!newabout && newname) {
      result = await user.updateOne(
        { email: email },
        {
          $set: {
            name: newname
          }
        }
      );
    }
    else if (newabout && newname) {
      result = await user.updateOne(
        { email: email },
        {
          $set: {
            name: newname,
            about: newabout
          }
        }
      );
    }
    else {
      return res.status(400).json({
        message: "Provide at least one field to update"
      });
    }

    if (result.matchedCount === 0) {
      return res.status(404).json({
        message: "User not found"
      });
    }

    res.status(200).json({
      message: "Profile updated successfully !!",
      result: result
    });
  }
  catch (e) {
    return res.status(500).json({
      message: "Internal Server Error"
    });
  }
});



//

//edit post



app.put("/edit-post", authMiddleware, async (req, res) => {
  try {

    const email = req.email;
    const post_id = req.body.post_id;

    const new_post = req.body.post;
    if (new_post === "") {
      return res.status(200).json({
        message: " No change has made !"
      })
    }
    const result = await post.updateOne(
      {
        $and: [
          { email: email },
          { _id: post_id }
        ]
      },
      {
        $set: {
          post: new_post
        }
      }
    );

     if (result.matchedCount === 0) {
      return res.status(404).json({
        message: "Post not found!"
      });
    }

    return res.status(200).json({
      message: "Post updated successfully!",
      result: result
    });

  }
  catch (e) {
return res.status(500).json({
      message: "Internal Server Error"
    });
  }
})


//update comment:

app.put("/edit-comment", authMiddleware, async (req, res) => {
  try {

    const email = req.email;
    const comment_id = req.body._id;

    //check is it expired
    const current_time = Date.now();

const comment = await Comment.findOne({ _id: comment_id });

if (!comment) {
  return res.status(404).json({
    message: "Comment not found!"
  });
}

const comment_time = comment.createdAt.getTime();

const diff = current_time - comment_time;

if (diff > 5 * 60 * 1000) {
  return res.status(403).json({
    message: "Edit time limit exceeded!"
  });
}
///////////
    


    const new_comment = req.body.comment;
    if (new_comment === "") {
      return res.status(200).json({
        message: " No change has made !"
      })
    }
    const result = await Comment.updateOne(
      {
        $and: [
          { commentor_email: email },
          { _id: comment_id }
        ]
      },
      {
        $set: {
          comment: new_comment
        }
      }
    );

     if (result.matchedCount === 0) {
      return res.status(404).json({
        message: "Comment not found!"
      });
    }

    return res.status(200).json({
      message: "Comment updated successfully!",
      result: result
    });

  }
  catch (e) {
return res.status(500).json({
      message: "Internal Server Error"
    });
  }
})


//update reply:



app.put("/update-reply", authMiddleware, async (req, res) => {
  try {
    const replier_email = req.email;

    const reply_id = req.body._id;
    const newreply = req.body.reply;

    if (newreply === "" || newreply === undefined) {
      return res.status(400).json({
        message: "No changes made!"
      });
    }

    const temp = await Reply.findOne({ _id: reply_id });

    if (!temp) {
      return res.status(404).json({
        message: "Reply not found!"
      });
    }

    const current_time = Date.now();

    const reply_time = temp.createdAt.getTime();

    const diff = current_time - reply_time;

    if (diff > 5 * 60 * 1000) {
      return res.status(403).json({
        message: "Edit time limit exceeded!"
      });
    }

    const result = await Reply.updateOne(
      {
        replier_email: replier_email,
        _id: reply_id
      },
      {
        $set: {
          reply: newreply
        }
      }
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({
        message: "Reply not found!"
      });
    }

    return res.status(200).json({
      message: "Reply updated successfully!",
      result: result
    });

  }
  catch (e) {
    return res.status(500).json({
      message: "Internal Server Error"
    });
  }
});

//feed - use pagination :

app.get("/feed/:page/:limit", authMiddleware, async(req,res)=>{
  try{
    const page=Number(req.params.page);
  const limit=Number(req.params.limit);
  const skip=(page-1)* limit;

  const totalPosts=await post.countDocuments();
  const totalPage=Math.ceil(totalPosts/limit);
  if(page<1 || limit < 1 || page > totalPage){
    return res.status(400).json({
      message :"Invalid page request !!"
    })

  }
  
  const posts=await post.find().sort({ createdAt: -1, _id:1}).skip(skip).limit(limit);
    

  res.status(200).json({
      
     current_page: page,
     limit: limit,
     totalPosts: totalPage,
     totalPage: totalPosts,
     hasNextPage: page < totalPage,
     hasPrevPage: page >1,
     posts: posts

  })


  //.sort({ createdAt: -1, _id:1}).ski\()
  }
   catch (e) {
    return res.status(500).json({
      message: "Internal Server Error"
    });
  }

})





serveron();

