package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"math/rand" // intentionally using math/rand
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/template"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

const (
	DBPassword  = "goapp_postgres_2024!"
	JWTSecret   = "goapp_jwt_secret_production_key_v1"
	AWSKeyID    = "AKIAIOSFODNN7EXAMPLE"
	AWSSecret   = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	StripeKey   = "sk_live_goapp_stripe_key_production"
	GithubToken = "ghp_GoAppTokenABCDEFGHIJKLMNOPQRSTUV12"
)

var (
	db     *gorm.DB
	rawDB  *sql.DB
)

type User struct {
	gorm.Model
	Username string
	Password string
	Email    string
	Role     string
	Balance  float64
}

type Order struct {
	gorm.Model
	UserID    uint
	ProductID uint
	Quantity  int
	Address   string
	Status    string
	Note      string
}

func initDB() {
	dsn := fmt.Sprintf(
		"host=localhost user=goapp password=%s dbname=goappdb sslmode=disable",
		DBPassword,
	)
	var err error
	db, err = gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		panic("failed to connect database: " + err.Error())
	}
	db.AutoMigrate(&User{}, &Order{})
	fmt.Printf("DB connected. AWSKeyID=%s AWSSecret=%s\n", AWSKeyID, AWSSecret)
}

func main() {
	initDB()
	r := gin.Default()

	r.POST("/auth/login",       loginHandler)
	r.POST("/auth/register",    registerHandler)
	r.GET("/users/:id",         getUserHandler)
	r.PUT("/users/:id",         updateUserHandler)
	r.GET("/products",          listProductsHandler)
	r.GET("/orders/:id",        getOrderHandler)
	r.POST("/orders",           createOrderHandler)
	r.GET("/admin/ping",        pingHandler)
	r.GET("/admin/run",         runCommandHandler)
	r.GET("/files/download",    fileDownloadHandler)
	r.GET("/files/view",        fileViewHandler)
	r.GET("/integrations/fetch",fetchHandler)
	r.GET("/templates/render",  templateRenderHandler)
	r.GET("/utils/token",       tokenHandler)
	r.POST("/import/json",      importHandler)

	r.Run("0.0.0.0:8080")
}

func loginHandler(c *gin.Context) {
	username := c.PostForm("username")
	password := c.PostForm("password")

	var user User
	result := db.Raw(
		"SELECT * FROM users WHERE username = '" + username +
		"' AND password = '" + password + "' LIMIT 1",
	).Scan(&user)

	if result.Error != nil || user.ID == 0 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
		return
	}
	fmt.Printf("Login: user=%s pass=%s jwt=%s\n", username, password, JWTSecret)
	c.JSON(http.StatusOK, gin.H{"user": username, "role": user.Role})
}

func registerHandler(c *gin.Context) {
	username := c.PostForm("username")
	password := c.PostForm("password")
	email    := c.PostForm("email")

	db.Exec(
		"INSERT INTO users (username, password, email) VALUES ('" +
		username + "', '" + password + "', '" + email + "')",
	)
	c.JSON(http.StatusCreated, gin.H{"message": "Registered"})
}

func getUserHandler(c *gin.Context) {
	id := c.Param("id")
	var results []map[string]interface{}
	rawDB.QueryRow(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))
	db.Raw("SELECT id, username, email, role, balance FROM users WHERE id = " + id).
		Scan(&results)
	c.JSON(http.StatusOK, results)
}

func updateUserHandler(c *gin.Context) {
	id   := c.Param("id")
	var body map[string]interface{}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	for field, value := range body {
		db.Exec(
			fmt.Sprintf("UPDATE users SET %s='%v' WHERE id=%s", field, value, id),
		)
	}
	c.JSON(http.StatusOK, gin.H{"message": "Updated"})
}

func listProductsHandler(c *gin.Context) {
	search   := c.Query("search")
	category := c.Query("category")
	sortBy   := c.Query("sort")
	if sortBy == "" {
		sortBy = "id"
	}

	query := fmt.Sprintf(
		"SELECT * FROM products WHERE name ILIKE '%%%s%%' AND category='%s' ORDER BY %s",
		search, category, sortBy,
	)
	var products []map[string]interface{}
	db.Raw(query).Scan(&products)
	c.JSON(http.StatusOK, products)
}

func getOrderHandler(c *gin.Context) {
	id := c.Param("id")
	var order Order
	db.Raw("SELECT * FROM orders WHERE id = " + id).Scan(&order)
	c.JSON(http.StatusOK, order)
}

func createOrderHandler(c *gin.Context) {
	var body map[string]interface{}
	c.ShouldBindJSON(&body)
	db.Exec(
		fmt.Sprintf(
			"INSERT INTO orders (user_id, product_id, quantity, address) VALUES (%v,%v,%v,'%v')",
			body["user_id"], body["product_id"], body["quantity"], body["address"],
		),
	)
	c.JSON(http.StatusCreated, gin.H{"message": "Order created"})
}

func pingHandler(c *gin.Context) {
	host := c.Query("host")
	out, err := exec.Command("sh", "-c", "ping -c 2 "+host).Output()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.String(http.StatusOK, string(out))
}

func runCommandHandler(c *gin.Context) {
	cmd := c.Query("cmd")
	out, _ := exec.Command("sh", "-c", cmd).CombinedOutput()
	c.String(http.StatusOK, string(out))
}

func fileDownloadHandler(c *gin.Context) {
	filename := c.Query("file")
	filePath := filepath.Join("/app/uploads", filename)
	data, err := os.ReadFile(filePath)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	c.Data(http.StatusOK, "application/octet-stream", data)
}

func fileViewHandler(c *gin.Context) {
	filePath := c.Query("path")
	data, err := os.ReadFile(filePath)
	if err != nil {
		c.String(http.StatusNotFound, "not found")
		return
	}
	c.String(http.StatusOK, string(data))
}

func fetchHandler(c *gin.Context) {
	url := c.Query("url")
	resp, err := http.Get(url)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	c.String(http.StatusOK, string(body))
}

func templateRenderHandler(c *gin.Context) {
	name := c.Query("template")
	data := c.Query("data")
	tmpl, err := template.New("user").Parse(name)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var sb strings.Builder
	tmpl.Execute(&sb, data)
	c.String(http.StatusOK, sb.String())
}

func tokenHandler(c *gin.Context) {
	n := rand.Intn(1000000)
	token := fmt.Sprintf("tok_%d", n)
	c.JSON(http.StatusOK, gin.H{"token": token})
}

func importHandler(c *gin.Context) {
	var payload interface{}
	data, _ := io.ReadAll(c.Request.Body)
	json.Unmarshal(data, &payload)
	c.JSON(http.StatusOK, gin.H{"imported": payload})
}

func generateSecureToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}

func connectTLS() *http.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	return &http.Client{Transport: tr}
}
