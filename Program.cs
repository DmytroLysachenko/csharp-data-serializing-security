using System.Text;
using System.Text.Json;
using System.Security.Cryptography;


public class Program {

    public class User {
        public string Name {get; set;}
        public string Email {get; set;}
        public string Password {get; set;}

        public string DataHash {get; set;}
        public void EncryptData() {
            Password= Convert.ToBase64String(Encoding.UTF8.GetBytes(Password));
        }

        public string GenerateHash() {

            using(SHA256 sha256 = SHA256.Create()){
                byte[] hashBytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(ToString()));
                return Convert.ToBase64String(hashBytes);
            }
        }
    }

    public static string SerializeUserData(User user) {

      if (string.IsNullOrWhiteSpace(user.Name) || string.IsNullOrWhiteSpace(user.Email) || string.IsNullOrWhiteSpace(user.Password))
        {
            Console.WriteLine("Invalid data, serialization aborted");
            return string.Empty;
        }

        user.EncryptData();

        user.DataHash = user.GenerateHash();

       return JsonSerializer.Serialize(user);
    }

    public static User DeserializeUserData(string jsonValue, bool isTrustedSource) {

    if (!isTrustedSource)
    {
        Console.WriteLine("Deserialization blocked: Untrusted source");
        return null;
    }

    var user = JsonSerializer.Deserialize<User>(jsonValue);

    string decodedPassword = Encoding.UTF8.GetString(Convert.FromBase64String(user.Password));

    user.Password = decodedPassword;

    string recomputed;

           using(SHA256 sha256 = SHA256.Create()){
                byte[] hashBytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(user.ToString()));
                recomputed =  Convert.ToBase64String(hashBytes);
            }

        Console.WriteLine("Recomputed hash "+recomputed);

            if (recomputed != user.DataHash)
            {
                Console.WriteLine("Integrity check failed!");
                return null;
            }

        return JsonSerializer.Deserialize<User>(jsonValue);
    }

    static void Main() {
        var newUser = new User{Name="Dmytro", Email="dlysachenko98@gmail.com", Password="Password123"};
  
        string jsonValue = SerializeUserData(newUser);

        Console.WriteLine($"Serialized User:{jsonValue}");

        var returnedUser = DeserializeUserData(jsonValue, true);

        Console.WriteLine($"Deserialized UserData results: Name:{returnedUser.Name} Email:{returnedUser.Email} Encoded Password:{returnedUser.Password}");
    }
}