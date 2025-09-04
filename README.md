# Tema 4- HTTP Client 
# Degeratu Razvan Andrei- 323CA

This is an HTTP client that can communicate with a server, having two user spaces - **admin**(privilleged) and **user**.
It implements functionalities for users, movies and collections.

## Global Variables and Macros
1. Host Address IP
2. PORT - Server Port
3. Max_retries - When the server used to be down and it was responding randomly, I added a functionality:
    if the return code was problematic, try to send the request again. If it fails again, the problem was with the code
    and it stops.
## Utilitaries 
1. read_line - Reads a line from input
2.  read_value - Prints a prompt and expects a value from stdin
3. send_request_with_retry() Sends a http request and tries again in case of error with code 5xx

## Supported features

### Admin functionalities
1. login_admin - Sends a POST request with username and password. Sets a session cookie.
2. logout_admin - Logs out current admin and sends a GET for logout. Deletes seession cookie

### User management
3. add_user - Sends a POST request with an username and a password. Needs an admin.
4. get_users - Sends a GET request and prints the users. Needs admin
5. delete_user - Sends a delete request with an username. Needs admin.

### User authentication
6. login - Sends a POST request with admin_usrname, username and password. Authenticates as a normal user.
    Saves a cookie
7. get_access - Sends a GET request and receives a JWT Token to access the movie library.  
8. logout - Sends a GET in order to logout. Deletes the JWT token.

### Movie management
9. get_movies - Sends a GET request. Prints the movies from a library. Needs library access
10. get_movie - Sends a GET request with an ID and prints details about the movie. Needs library access
11.  add_movie - Sends a POST request with details about the movie. Needs library access
12.  update_movie - Sends a PUT request with the new details about the movie with the required movie ID. needs library access
13. delete_movie  - Sends a DELETE request to delete a movie. Needs library access

### COllection management

14. get_collections - Sends a GET request. Prints movie libraries. Neds library access.
15. add_collection - Sends a POST request. Creates a new collection. Needs library access
16. get_collection - Sends a GET request. Prints details about a specific collection.
17. add_movie_to_collection - Sends a POST request in order to add a movie to a collection. 
18. delete_movie_from_collection - Sends a DELETE request in order to delete a movie from collection.

## Error management:
    For every request, the client checks the response code and displays it accordingly.
## HTTP requests
    I used the code from lab9 (https://gitlab.cs.pub.ro/pcom/pcom-laboratoare-public/-/tree/master/lab9?ref_type=heads) 
    and I implemented compute_delete_request in a similar manner. Given the fact that PUT request was used only once, I found it 
    easier to just modify the POST.
## JSON parsing
    At first, I tried parsing the objects as strings by myself but it got time consuming quickly and I decided to use Parson
    (https://github.com/kgabis/parson).

## Compile

In the root directory, run ```make```. 

## Run

In the root directory, run ```./client``` and your commands 

## Ways to improve:
Break the client.c file into multiple files. I was thinking about user.c, movie.c and collection.c but ran out of time 