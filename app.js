const express=require('express');   
const app=express();
const cookieParser=require('cookie-parser');
const path=require('path');
const user=require('./models/user');
const bcrypt=require('bcrypt');
const jwt=require('jsonwebtoken');  

app.set('view engine','ejs');
app.use(express.json());
app.use(express.urlencoded({extended:true}));
app.use(express.static(path.join(__dirname,'public')));
app.use(cookieParser());



app.get('/',(req,res)=>{
    res.redirect('/login');
});
app.get('/create',(req,res)=>{
    res.render('index');
});
app.post('/create', async (req,res)=>{

    const {username,email,password,age}=req.body;
    bcrypt.genSalt(10,(err,salt)=>{
         bcrypt.hash(password,salt,async (err,hashedPassword)=>{
            let userData= await user.create({
                username,
                email,
                password:hashedPassword,
                age
            })
            const token= jwt.sign({email},'secret');
            res.cookie('token',token);
            res.send(userData);
        });
    });

});
app.get('/login',(req,res)=>{
    res.render('login');
}); 
app.post('/login',async(req,res)=>{
    let isuser= await user.findOne({email:req.body.email});
    if(!isuser){
        res.send('something went wrong');
    }
    bcrypt.compare(req.body.password,isuser.password,(err,result)=>{
        if(result){
            const token= jwt.sign({email:isuser.email},'secret');
            res.cookie('token',token);
            res.send('login successful');
        }else{
            res.send('something went wrong');
        }   
    });
});
app.get('/logout' ,(req,res)=>{
    res.cookie('token',"");
    res.redirect('/');
});

app.listen(3000,()=>{
    console.log('server is running on port 3000');
});