using System;
using System.Security.Cryptography;
using System.Text;
using System.IO;

/*
 * 
 * This is based on work by IntelligentPlant.DpapiEncrypt
 * 
 * I wanted to remove the external dependency to the command line parser utility, have it read/write files and simplify the options
 * 
 * As identity that will encrypt/decrypt:
 *   dpapi-crypter encrypt <filename>
 * Will place the file contents, encrypted, in the same location with a .encrypted extension
 * 
 *   dpapi-crypter decrypt <filename>
 * Will print the decrypted contents to stdout
 * 
 */

namespace dpapi_crypter
{
    class Program
    {
        static void Main(string[] args)
        {
            if (args.Length != 2)
            {
                throw new Exception("Must give 2 arguments: encrypt|decrypt filename");
            }

            string action = args[0];
            string fileName = args[1];

            if (action.Equals("encrypt"))
                WriteFile(fileName, Encrypt(ReadFile(fileName), DataProtectionScope.CurrentUser));
            else if (action.Equals("decrypt"))
                Decrypt(ReadFile(fileName));

            return;
        }

        private static string ReadFile(string fileName)
        {
            string content = "";
            try
            {
                StreamReader sr = new StreamReader(fileName);
                content = sr.ReadToEnd();
                sr.Close();
            } catch (Exception e)
            {
                Console.WriteLine("Error: " + e.Message);
            }

            return content;
        }

        private static void WriteFile(string fileName, string content)
        {
            string newFile = fileName + ".encrypted";
            try
            {
                StreamWriter sw = new StreamWriter(newFile);
                sw.Write(content);
                sw.Close();
                Console.WriteLine("Wrote encrypted contents to " + newFile);
            } catch (Exception e)
            {
                Console.WriteLine("Error: " + e.Message);
            }
        }

        private static string Encrypt(string value, DataProtectionScope scope, string entropy = null)
        {
            var entropyBytes = string.IsNullOrWhiteSpace(entropy)
                    ? null
                    : Encoding.UTF8.GetBytes(entropy);

            var bytes = Encoding.UTF8.GetBytes(value);
            var encrypted = Convert.ToBase64String(ProtectedData.Protect(bytes, entropyBytes, scope));

            return encrypted;
        }


        private static int Decrypt(string value, string entropy = null)
        {
            var entropyBytes = string.IsNullOrWhiteSpace(entropy)
                    ? null
                    : Convert.FromBase64String(entropy);

            try
            {
                var bytes = Convert.FromBase64String(value);
                // Doesn't matter which scope is specified when decrypting. 
                // See https://stackoverflow.com/questions/19164926/data-protection-api-scope-localmachine-currentuser
                var decrypted = Encoding.UTF8.GetString(ProtectedData.Unprotect(bytes, entropyBytes, default));
                Console.WriteLine(decrypted);
            }
            catch (CryptographicException e)
            {
                Console.WriteLine();
                Console.Error.WriteLine(e.Message);
                return 1;
            }

            return 0;
        }
    }
}
